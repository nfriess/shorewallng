// SPDX-License-Identifier: GPL-2.0-or-later
//! The sets that the nftables writer makes for matches that keep state per
//! address or port: the rate limits of `-m hashlimit` and the connection
//! counts of `-m connlimit`.
//!
//! iptables keeps that state in the match itself. nftables keeps it in the
//! elements of a dynamic set of shorewallng's table: a rule adds the
//! packet's key (its address, or address and port) to the set, and the
//! element carries a `limit` or `ct count` of its own, so every key has its
//! own rate or count.
//!
//! * A hashlimit set is named after the hashlimit table
//!   (`--hashlimit-name lograte` gives `hashlimit.lograte`): rules with the
//!   same table name share their buckets, as they do with iptables. Its
//!   elements expire after the table's expiry time (`--hashlimit-htable-expire`,
//!   ten seconds when not given); the set holds at most
//!   `--hashlimit-htable-max` elements (65535 when not given).
//! * Each connlimit rule gets a set of its own (`connlimit.0`,
//!   `connlimit.1`, ...), as each iptables rule counts on its own. An
//!   element goes when its connections have ended.
//! * A `-m recent` list is a set named after the list (`--name sticky001`
//!   gives `recent.sticky001`), shared by every rule that names it. Its
//!   elements expire after the `--seconds` of the rules that test the list
//!   ([`Sets::recent`]): an address is in the set while it was seen within
//!   that time, which is what those rules test. A list that rules test with
//!   different `--seconds` (MACLIST_TTL tests the list with them and without
//!   them) is a set for each: `recent.<list>.<seconds>s` with that timeout,
//!   and `recent.<list>` without one for the tests without `--seconds`.
//!   The rules that add or refresh an address write it to every set of the
//!   list. The `--seconds` of each list are known before the rules are
//!   written ([`Sets::plan_recent_test`]).
//!
//! Set names have a `.` in them, so nft never reads one as a keyword.
//!
//! The sets of the configuration ([`Sets::declared`]: the sets file's, the
//! dynamic blacklist and the dynamic zones' sets, see
//! `crate::rules::sets`) come first in the table, with the elements that
//! the configuration gives them ([`declaration`], [`elements`]); their
//! names are those of [`super::names::set_name`].
//!
//! The same list holds the conntrack helper objects that the `CT --helper`
//! targets assign ([`Sets::ct_helper`]): nftables assigns a helper through
//! an object of the table (`ct helper set "ftp-0"`), which names the kernel's
//! helper and its protocol; the named counters of `-m nfacct`
//! ([`Sets::counter`]); and the chains that the writer adds of its own
//! ([`Sets::chain`]), which do in several rules what one iptables target
//! does (see `super::targets`).

use super::marks::MarkValues;
use super::names::{chain_name, escape};
use crate::chains::Table;
use crate::rules::sets::SetDecl;

/// The elements a set holds when nothing else is given.
pub const DEFAULT_SIZE: &str = "65535";

/// The expiry time of a hashlimit bucket that is not given, in
/// milliseconds (the kernel's default).
pub const DEFAULT_EXPIRE_MS: u64 = 10_000;

/// One set of the table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetDef {
    pub name: String,
    /// The type of the key (`ipv4_addr`, `ipv4_addr . inet_service`).
    pub key: String,
    /// The elements expire after this time (an nft time: `10s`), when set.
    pub timeout: Option<String>,
    /// The most elements.
    pub size: String,
}

impl SetDef {
    /// The body of the `add set` command, after the set's name.
    pub fn body(&self) -> String {
        match &self.timeout {
            Some(t) => format!("{{ type {}; flags dynamic,timeout; timeout {}; size {}; }}", self.key, t, self.size),
            None => format!("{{ type {}; flags dynamic; size {}; }}", self.key, self.size),
        }
    }
}

/// A conntrack helper object of the table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelperDef {
    /// The object's name in the table.
    pub name: String,
    /// The kernel's name of the helper (`ftp`, `ftp-0`, `Q.931`).
    pub helper: String,
    /// Its protocol (`tcp`, `udp`).
    pub proto: &'static str,
}

impl HelperDef {
    /// The body of the `add ct helper` command, after the object's name.
    pub fn body(&self) -> String {
        format!("{{ type \"{}\" protocol {}; }}", self.helper, self.proto)
    }
}

/// The body of the `add set` command of a set of the configuration, after
/// its name: `{ type ipv4_addr . inet_service; flags interval; timeout 1h; counter; }`.
pub fn declaration(d: &SetDecl) -> String {
    let types: Vec<&str> = d.fields.iter().map(|f| f.nft_type()).collect();
    let mut body = format!("{{ type {};", types.join(" . "));
    let flags: Vec<&str> = [(d.interval, "interval"), (d.timeout_flag, "timeout"), (d.dynamic, "dynamic")].iter().filter(|(on, _)| *on).map(|(_, f)| *f).collect();
    if !flags.is_empty() {
        body.push_str(&format!(" flags {};", flags.join(",")));
    }
    if let Some(t) = &d.timeout {
        body.push_str(&format!(" timeout {};", t));
    }
    if d.counter {
        body.push_str(" counter;");
    }
    body.push_str(" }");
    body
}

/// The elements of a set of the configuration, as the body of an `add
/// element` command after the set's name (`{ 10.0.0.1 . 80, 10.0.0.2 . 22 }`);
/// None when it has none.
pub fn elements(d: &SetDecl) -> Option<String> {
    if d.elements.is_empty() {
        return None;
    }
    let e: Vec<String> = d.elements.iter().map(|e| e.join(" . ")).collect();
    Some(format!("{{ {} }}", e.join(", ")))
}

/// The sets and conntrack helper objects a ruleset needs, in the order the
/// rules first need them.
#[derive(Debug, Default)]
pub struct Sets {
    /// The sets of the configuration.
    pub declared: Vec<SetDecl>,
    pub defs: Vec<SetDef>,
    pub helpers: Vec<HelperDef>,
    /// The named counters (`add counter`), by their names in the table.
    pub counters: Vec<String>,
    /// The secmark objects: the security context of each, in the order of
    /// their names (`secmark.0`, `secmark.1`, ...).
    pub secmarks: Vec<String>,
    /// The writer's own chains: each name, with the bodies of its rules.
    pub chains: Vec<(String, Vec<String>)>,
    /// The values that the rules give the marks, found before the rules
    /// are written (None: not looked for).
    pub marks: Option<MarkValues>,
    connlimits: usize,
    /// The `--seconds` of the rules that test each recent list so far
    /// (None: tested without `--seconds`), by set name.
    recent_seconds: Vec<(String, Option<String>)>,
    /// The `--seconds` of the rules that test each recent list (None:
    /// without `--seconds`), each value once, by list name, as found
    /// before the rules are written.
    recent_plan: Vec<(String, Vec<Option<String>>)>,
}

/// Why a recent list cannot be a set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecondsDiffer;

/// A time in milliseconds as nft writes it.
pub fn nft_time(ms: u64) -> String {
    if ms % 1000 == 0 {
        format!("{}s", ms / 1000)
    } else {
        format!("{}ms", ms)
    }
}

impl Sets {
    /// The writer's sets of a ruleset with the sets of the configuration
    /// `declared`.
    pub fn with_declared(declared: &[SetDecl]) -> Sets {
        Sets { declared: declared.to_vec(), ..Default::default() }
    }

    /// The set of the configuration named `name`.
    pub fn declared(&self, name: &str) -> Option<&SetDecl> {
        self.declared.iter().find(|d| d.name == name)
    }

    /// The set of the hashlimit table `table` with keys of type `key`,
    /// elements that expire after `timeout` and at most `size` elements. A
    /// table used with another key type, expiry or size gets a set of its
    /// own (`hashlimit.lograte.2`).
    pub fn hashlimit(&mut self, table: &str, key: &str, timeout: String, size: &str) -> String {
        let base = format!("hashlimit.{}", escape(table));
        let mut n = 1;
        loop {
            let name = if n == 1 { base.clone() } else { format!("{}.{}", base, n) };
            match self.defs.iter().find(|d| d.name == name) {
                None => {
                    self.defs.push(SetDef { name: name.clone(), key: key.to_string(), timeout: Some(timeout), size: size.to_string() });
                    return name;
                }
                Some(d) if d.key == key && d.timeout.as_deref() == Some(timeout.as_str()) && d.size == size => return name,
                Some(_) => n += 1,
            }
        }
    }

    /// A new set for the connection counts of one connlimit rule, with keys
    /// of type `key`.
    pub fn connlimit(&mut self, key: &str) -> String {
        let name = format!("connlimit.{}", self.connlimits);
        self.connlimits += 1;
        self.defs.push(SetDef { name: name.clone(), key: key.to_string(), timeout: None, size: DEFAULT_SIZE.to_string() });
        name
    }

    /// Before the rules are written: a rule tests the recent list `list`
    /// with `seconds` (`--seconds`), or without (None).
    pub fn plan_recent_test(&mut self, list: &str, seconds: Option<&str>) {
        let seconds = seconds.map(str::to_string);
        match self.recent_plan.iter_mut().find(|(l, _)| l == list) {
            Some((_, values)) if values.contains(&seconds) => {}
            Some((_, values)) => values.push(seconds),
            None => self.recent_plan.push((list.to_string(), vec![seconds])),
        }
    }

    /// The sets of the recent list `list`, with keys of type `key`, for a
    /// rule that tests the list (`--rcheck`, `--update`) with `seconds`
    /// (`test` is `Some(seconds)`), or that only writes it (`--set`,
    /// `--remove`: `test` is None): the set that the rule tests, and every
    /// set of the list, which a rule that adds or refreshes an address
    /// writes (see the module comment).
    ///
    /// When the rules were not planned with [`Sets::plan_recent_test`] to
    /// test the list with different `--seconds`, the list is one set, and
    /// every rule that tests it must give the same `--seconds`: they are
    /// the set's timeout (no timeout when none is given).
    pub fn recent(&mut self, list: &str, key: &str, test: Option<Option<&str>>) -> Result<(String, Vec<String>), SecondsDiffer> {
        let base = format!("recent.{}", escape(list));
        let planned = self.recent_plan.iter().find(|(l, _)| l == list).map(|(_, v)| v.clone()).unwrap_or_default();
        if planned.len() > 1 {
            let named: Vec<(Option<String>, String)> = planned
                .iter()
                .map(|v| {
                    let name = match v {
                        Some(s) => format!("{}.{}s", base, s),
                        None => base.clone(),
                    };
                    (v.clone(), name)
                })
                .collect();
            for (v, name) in &named {
                if !self.defs.iter().any(|d| d.name == *name) {
                    self.defs.push(SetDef { name: name.clone(), key: key.to_string(), timeout: v.as_ref().map(|s| format!("{}s", s)), size: DEFAULT_SIZE.to_string() });
                }
            }
            let tested = match test {
                Some(seconds) => named.iter().find(|(v, _)| v.as_deref() == seconds).map(|(_, n)| n.clone()).ok_or(SecondsDiffer)?,
                None => named[0].1.clone(),
            };
            return Ok((tested, named.into_iter().map(|(_, n)| n).collect()));
        }
        let name = base;
        if !self.defs.iter().any(|d| d.name == name) {
            self.defs.push(SetDef { name: name.clone(), key: key.to_string(), timeout: None, size: DEFAULT_SIZE.to_string() });
        }
        if let Some(seconds) = test {
            match self.recent_seconds.iter().find(|(n, _)| *n == name) {
                Some((_, s)) if s.as_deref() != seconds => return Err(SecondsDiffer),
                Some(_) => {}
                None => {
                    self.recent_seconds.push((name.clone(), seconds.map(str::to_string)));
                    if let Some(s) = seconds {
                        let def = self.defs.iter_mut().find(|d| d.name == name).expect("added above");
                        def.timeout = Some(format!("{}s", s));
                    }
                }
            }
        }
        Ok((name.clone(), vec![name]))
    }

    /// The named counter of the nfacct object `object`: its name in the
    /// table (`nfacct.` and the object's name, escaped as a chain name
    /// would be).
    pub fn counter(&mut self, object: &str) -> String {
        let name = format!("nfacct.{}", escape(object));
        if !self.counters.contains(&name) {
            self.counters.push(name.clone());
        }
        name
    }

    /// The writer's own chain `name`, with the rules `rules` (bodies of
    /// `add rule` commands), added unless it is there.
    pub fn chain(&mut self, name: &str, rules: impl FnOnce() -> Vec<String>) -> String {
        if !self.chains.iter().any(|(n, _)| n == name) {
            self.chains.push((name.to_string(), rules()));
        }
        name.to_string()
    }

    /// The secmark object of the security context `context`: its name in
    /// the table.
    pub fn secmark(&mut self, context: &str) -> String {
        let n = match self.secmarks.iter().position(|c| c == context) {
            Some(n) => n,
            None => {
                self.secmarks.push(context.to_string());
                self.secmarks.len() - 1
            }
        };
        format!("secmark.{}", n)
    }

    /// The object of the kernel's conntrack helper `helper`, of the
    /// protocol `proto`: its name in the table. The object is named after
    /// the helper as a chain would be (`ftp-0`, `.kftp`, `Q..931`).
    pub fn ct_helper(&mut self, helper: &str, proto: &'static str) -> String {
        let name = chain_name(Table::Filter, helper);
        if !self.helpers.iter().any(|h| h.name == name) {
            self.helpers.push(HelperDef { name: name.clone(), helper: helper.to_string(), proto });
        }
        name
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashlimit_sets_are_shared_by_table_name() {
        let mut s = Sets::default();
        assert_eq!(s.hashlimit("lograte", "ipv4_addr", nft_time(10_000), DEFAULT_SIZE), "hashlimit.lograte");
        assert_eq!(s.hashlimit("lograte", "ipv4_addr", nft_time(10_000), DEFAULT_SIZE), "hashlimit.lograte");
        // another key type, expiry or size: another set
        assert_eq!(s.hashlimit("lograte", "ipv4_addr . inet_service", nft_time(10_000), DEFAULT_SIZE), "hashlimit.lograte.2");
        assert_eq!(s.hashlimit("lograte", "ipv4_addr", nft_time(60_000), DEFAULT_SIZE), "hashlimit.lograte.3");
        assert_eq!(s.hashlimit("lograte", "ipv4_addr", nft_time(10_000), "100"), "hashlimit.lograte.4");
        assert_eq!(s.hashlimit("my~table", "ipv4_addr", nft_time(10_000), DEFAULT_SIZE), "hashlimit.my.ttable");
        assert_eq!(s.defs.len(), 5);
        assert_eq!(s.defs[0].body(), "{ type ipv4_addr; flags dynamic,timeout; timeout 10s; size 65535; }");
        assert_eq!(s.defs[2].body(), "{ type ipv4_addr; flags dynamic,timeout; timeout 60s; size 65535; }");
    }

    #[test]
    fn configuration_sets() {
        let mut d = SetDecl::for_test("svc", "addr.inet_proto.inet_service", "interval,timeout,dynamic,counter");
        d.timeout = Some("1h".to_string());
        assert_eq!(declaration(&d), "{ type ipv4_addr . inet_proto . inet_service; flags interval,timeout,dynamic; timeout 1h; counter; }");
        assert_eq!(elements(&d), None);
        d.elements = vec![vec!["10.0.0.0/8".into(), "tcp".into(), "22".into()], vec!["10.1.0.1".into(), "udp".into(), "53".into()]];
        assert_eq!(elements(&d).as_deref(), Some("{ 10.0.0.0/8 . tcp . 22, 10.1.0.1 . udp . 53 }"));
        let d = SetDecl::for_test("macs", "ether_addr", "");
        assert_eq!(declaration(&d), "{ type ether_addr; }");
        let s = Sets::with_declared(&[d]);
        assert!(s.declared("macs").is_some() && s.declared("svc").is_none());
    }

    #[test]
    fn connlimit_sets_are_one_per_rule() {
        let mut s = Sets::default();
        assert_eq!(s.connlimit("ipv4_addr"), "connlimit.0");
        assert_eq!(s.connlimit("ipv4_addr"), "connlimit.1");
        assert_eq!(s.defs[1].body(), "{ type ipv4_addr; flags dynamic; size 65535; }");
    }

    #[test]
    fn recent_sets_are_shared_by_list_name() {
        let one = |n: &str| Ok((n.to_string(), vec![n.to_string()]));
        let mut s = Sets::default();
        assert_eq!(s.recent("sticky001", "ipv4_addr", None), one("recent.sticky001"));
        assert_eq!(s.defs[0].body(), "{ type ipv4_addr; flags dynamic; size 65535; }");
        // the first test gives the timeout; the others must agree
        assert_eq!(s.recent("sticky001", "ipv4_addr", Some(Some("300"))), one("recent.sticky001"));
        assert_eq!(s.recent("sticky001", "ipv4_addr", Some(Some("300"))), one("recent.sticky001"));
        assert_eq!(s.recent("sticky001", "ipv4_addr", Some(Some("60"))), Err(SecondsDiffer));
        assert_eq!(s.recent("sticky001", "ipv4_addr", Some(None)), Err(SecondsDiffer));
        assert_eq!(s.defs[0].body(), "{ type ipv4_addr; flags dynamic,timeout; timeout 300s; size 65535; }");
        assert_eq!(s.recent("SSH~x", "ipv6_addr", Some(None)), one("recent.SSH.tx"));
        assert_eq!(s.recent("SSH~x", "ipv6_addr", Some(Some("1"))), Err(SecondsDiffer));
        assert_eq!(s.defs[1].body(), "{ type ipv6_addr; flags dynamic; size 65535; }");
        assert_eq!(s.defs.len(), 2);
    }

    /// A list that the rules test with different `--seconds` is a set for
    /// each; a rule that writes the list writes every one of them.
    #[test]
    fn recent_lists_tested_with_different_seconds() {
        let mut s = Sets::default();
        for seconds in [Some("10"), None, Some("10")] {
            s.plan_recent_test("eth1_mac", seconds);
        }
        s.plan_recent_test("other", Some("5"));
        let all = vec!["recent.eth1_mac.10s".to_string(), "recent.eth1_mac".to_string()];
        assert_eq!(s.recent("eth1_mac", "ipv4_addr", None), Ok(("recent.eth1_mac.10s".to_string(), all.clone())));
        assert_eq!(s.recent("eth1_mac", "ipv4_addr", Some(Some("10"))), Ok(("recent.eth1_mac.10s".to_string(), all.clone())));
        assert_eq!(s.recent("eth1_mac", "ipv4_addr", Some(None)), Ok(("recent.eth1_mac".to_string(), all)));
        assert_eq!(s.recent("eth1_mac", "ipv4_addr", Some(Some("20"))), Err(SecondsDiffer));
        assert_eq!(s.defs.len(), 2);
        assert_eq!(s.defs[0].body(), "{ type ipv4_addr; flags dynamic,timeout; timeout 10s; size 65535; }");
        assert_eq!(s.defs[1].body(), "{ type ipv4_addr; flags dynamic; size 65535; }");
        // a list planned with one value is one set, as without a plan
        assert_eq!(s.recent("other", "ipv4_addr", Some(Some("5"))), Ok(("recent.other".to_string(), vec!["recent.other".to_string()])));
        assert_eq!(s.defs[2].body(), "{ type ipv4_addr; flags dynamic,timeout; timeout 5s; size 65535; }");
    }

    #[test]
    fn named_counters_are_one_per_object() {
        let mut s = Sets::default();
        assert_eq!(s.counter("cnt1"), "nfacct.cnt1");
        assert_eq!(s.counter("web%1"), "nfacct.web.p1");
        assert_eq!(s.counter("cnt1"), "nfacct.cnt1");
        assert_eq!(s.counters, ["nfacct.cnt1", "nfacct.web.p1"]);
        assert!(s.defs.is_empty());
    }

    #[test]
    fn own_chains_are_added_once() {
        let mut s = Sets::default();
        assert_eq!(s.chain("mark/save-ff", || vec!["a".into()]), "mark/save-ff");
        assert_eq!(s.chain("mark/save-ff", || vec!["b".into()]), "mark/save-ff");
        assert_eq!(s.chains, [("mark/save-ff".to_string(), vec!["a".to_string()])]);
    }

    #[test]
    fn helper_objects_are_one_per_helper() {
        let mut s = Sets::default();
        assert_eq!(s.ct_helper("ftp-0", "tcp"), "ftp-0");
        assert_eq!(s.ct_helper("ftp", "tcp"), ".kftp");
        assert_eq!(s.ct_helper("ftp-0", "tcp"), "ftp-0");
        assert_eq!(s.ct_helper("Q.931", "tcp"), "Q..931");
        assert_eq!(s.helpers.len(), 3);
        assert_eq!(s.helpers[0].body(), "{ type \"ftp-0\" protocol tcp; }");
        assert_eq!(s.helpers[2].body(), "{ type \"Q.931\" protocol tcp; }");
        assert!(s.defs.is_empty());
    }

    #[test]
    fn times() {
        assert_eq!(nft_time(10_000), "10s");
        assert_eq!(nft_time(1_500), "1500ms");
        assert_eq!(nft_time(3_600_000), "3600s");
    }
}
