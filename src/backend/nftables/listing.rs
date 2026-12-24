// SPDX-License-Identifier: GPL-2.0-or-later
//! What `nft -j list ...` says about the running ruleset, read with
//! [`super::json`].
//!
//! nft's JSON output (libnftables-json(5)) is one object,
//! `{"nftables": [...]}`, whose array holds one object per item, keyed by
//! its kind: `metainfo` (nft's version), `table`, `chain`, `rule`, `set`,
//! `map`, `element`, `counter`, `ct helper`, ... [`Listing::read`] keeps
//! the items this program uses, as [`Item`]s, in the order nft lists them,
//! and counts the others. A field that an item lacks or that has another
//! type is left empty rather than refused, so that a newer nft that adds
//! or changes fields is still read.

use super::json::{self, Json};
use crate::chains::Table;

/// A table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableItem {
    pub family: String,
    pub name: String,
    pub handle: Option<u64>,
}

/// A chain; `kind`, `hook`, `prio` and `policy` only for a base chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainItem {
    pub family: String,
    pub table: String,
    pub name: String,
    pub handle: Option<u64>,
    /// `type`: filter, nat or route.
    pub kind: Option<String>,
    pub hook: Option<String>,
    pub prio: Option<i64>,
    pub policy: Option<String>,
}

/// A rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleItem {
    pub family: String,
    pub table: String,
    pub chain: String,
    pub handle: Option<u64>,
    pub comment: Option<String>,
    /// The packets and bytes of the rule's first `counter` statement that
    /// counts in the rule (not in a named counter).
    pub counter: Option<(u64, u64)>,
    /// The statements (`expr`), as nft gives them.
    pub expr: Vec<Json>,
}

impl RuleItem {
    /// The statements without the counters: what the rule does, to
    /// compare it with another rule.
    pub fn uncounted(&self) -> Vec<&Json> {
        self.expr.iter().filter(|e| e.get("counter").is_none()).collect()
    }
}

/// A set or a map.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetItem {
    pub family: String,
    pub table: String,
    pub name: String,
    /// `set` or `map`.
    pub item: &'static str,
    /// The flags (`interval`, `timeout`, ...).
    pub flags: Vec<String>,
    /// The elements (`elem`), as nft gives them: a value, or an object
    /// such as `{"prefix": ...}`, `{"range": ...}` or `{"elem": {"val":
    /// ..., "timeout": ..., "expires": ...}}`.
    pub elements: Vec<Json>,
}

/// A named counter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CounterItem {
    pub family: String,
    pub table: String,
    pub name: String,
    pub packets: Option<u64>,
    pub bytes: Option<u64>,
}

/// One item of a listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Item {
    Table(TableItem),
    Chain(ChainItem),
    Rule(RuleItem),
    Set(SetItem),
    Counter(CounterItem),
}

/// A listing of `nft -j`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Listing {
    /// nft's version, from `metainfo`.
    pub version: Option<String>,
    /// `json_schema_version` from `metainfo`.
    pub schema: Option<u64>,
    pub items: Vec<Item>,
    /// The number of items of other kinds.
    pub others: usize,
}

/// Why a listing could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListingError {
    Json(json::JsonError),
    /// Valid JSON, but not `{"nftables": [...]}`.
    NotAListing,
}

impl std::fmt::Display for ListingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ListingError::Json(e) => write!(f, "{}", e),
            ListingError::NotAListing => f.write_str("not an nftables listing"),
        }
    }
}

fn string(v: &Json, key: &str) -> String {
    v.str_of(key).unwrap_or_default().to_string()
}

fn number(v: &Json, key: &str) -> Option<u64> {
    v.get(key).and_then(Json::as_u64)
}

fn optional(v: &Json, key: &str) -> Option<String> {
    v.str_of(key).map(str::to_string)
}

impl Listing {
    /// Read the output of `nft -j list ...`. nft writes nothing at all for
    /// some empty listings; that is an empty listing.
    pub fn read(text: &str) -> Result<Listing, ListingError> {
        let mut l = Listing::default();
        if text.trim().is_empty() {
            return Ok(l);
        }
        let doc = json::parse(text).map_err(ListingError::Json)?;
        let items = doc.get("nftables").and_then(Json::as_array).ok_or(ListingError::NotAListing)?;
        for it in items {
            let Some([(kind, v)]) = it.as_object() else {
                l.others += 1;
                continue;
            };
            let item = match kind.as_str() {
                "metainfo" => {
                    l.version = optional(v, "version");
                    l.schema = number(v, "json_schema_version");
                    continue;
                }
                "table" => Item::Table(TableItem { family: string(v, "family"), name: string(v, "name"), handle: number(v, "handle") }),
                "chain" => Item::Chain(ChainItem {
                    family: string(v, "family"),
                    table: string(v, "table"),
                    name: string(v, "name"),
                    handle: number(v, "handle"),
                    kind: optional(v, "type"),
                    hook: optional(v, "hook"),
                    prio: v.get("prio").and_then(Json::as_i64),
                    policy: optional(v, "policy"),
                }),
                "rule" => {
                    let expr = v.get("expr").and_then(Json::as_array).unwrap_or_default().to_vec();
                    // a named counter's statement is its name
                    let counter = expr.iter().find_map(|e| {
                        let c = e.get("counter")?;
                        Some((number(c, "packets")?, number(c, "bytes")?))
                    });
                    Item::Rule(RuleItem { family: string(v, "family"), table: string(v, "table"), chain: string(v, "chain"), handle: number(v, "handle"), comment: optional(v, "comment"), counter, expr })
                }
                "set" | "map" => Item::Set(SetItem {
                    family: string(v, "family"),
                    table: string(v, "table"),
                    name: string(v, "name"),
                    item: if kind == "set" { "set" } else { "map" },
                    // a list of names; one name alone may be a string
                    flags: match v.get("flags") {
                        Some(f) => f.as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect()).or_else(|| f.as_str().map(|x| vec![x.to_string()])).unwrap_or_default(),
                        None => Vec::new(),
                    },
                    elements: v.get("elem").and_then(Json::as_array).unwrap_or_default().to_vec(),
                }),
                "counter" => Item::Counter(CounterItem { family: string(v, "family"), table: string(v, "table"), name: string(v, "name"), packets: number(v, "packets"), bytes: number(v, "bytes") }),
                _ => {
                    l.others += 1;
                    continue;
                }
            };
            l.items.push(item);
        }
        Ok(l)
    }

    pub fn tables(&self) -> impl Iterator<Item = &TableItem> {
        self.items.iter().filter_map(|i| match i {
            Item::Table(t) => Some(t),
            _ => None,
        })
    }

    /// The chains of the table `table` of the family `family`.
    pub fn chains<'a>(&'a self, family: &'a str, table: &'a str) -> impl Iterator<Item = &'a ChainItem> + 'a {
        self.items.iter().filter_map(move |i| match i {
            Item::Chain(c) if c.family == family && c.table == table => Some(c),
            _ => None,
        })
    }

    /// The rules of the table `table` of the family `family`.
    pub fn rules<'a>(&'a self, family: &'a str, table: &'a str) -> impl Iterator<Item = &'a RuleItem> + 'a {
        self.items.iter().filter_map(move |i| match i {
            Item::Rule(r) if r.family == family && r.table == table => Some(r),
            _ => None,
        })
    }

    /// The sets and maps of the table `table` of the family `family`.
    pub fn sets<'a>(&'a self, family: &'a str, table: &'a str) -> impl Iterator<Item = &'a SetItem> + 'a {
        self.items.iter().filter_map(move |i| match i {
            Item::Set(s) if s.family == family && s.table == table => Some(s),
            _ => None,
        })
    }

    /// The named counters of the table `table` of the family `family`.
    pub fn counters<'a>(&'a self, family: &'a str, table: &'a str) -> impl Iterator<Item = &'a CounterItem> + 'a {
        self.items.iter().filter_map(move |i| match i {
            Item::Counter(c) if c.family == family && c.table == table => Some(c),
            _ => None,
        })
    }

    /// Is the table `table` of the family `family` in the listing?
    pub fn has_table(&self, family: &str, table: &str) -> bool {
        self.tables().any(|t| t.family == family && t.name == table)
    }
}

/// An element of a set as nft writes it in a set's listing: an address
/// (`10.0.0.1`), a network (`10.0.0.0/8`) or a range
/// (`10.0.0.1-10.0.0.9`), without its timeout; concatenations are joined
/// with ` . `.
pub fn element_text(e: &Json) -> String {
    if let Some(v) = e.get("elem").and_then(|x| x.get("val")) {
        return element_text(v);
    }
    if let Some(p) = e.get("prefix") {
        let addr = p.get("addr").map(element_text).unwrap_or_default();
        return format!("{}/{}", addr, p.get("len").and_then(Json::as_u64).unwrap_or(0));
    }
    if let Some(r) = e.get("range").and_then(Json::as_array) {
        return r.iter().map(element_text).collect::<Vec<_>>().join("-");
    }
    if let Some(c) = e.get("concat").and_then(Json::as_array) {
        return c.iter().map(element_text).collect::<Vec<_>>().join(" . ");
    }
    match e {
        Json::String(s) => s.clone(),
        Json::Number(n) => n.clone(),
        Json::Bool(b) => b.to_string(),
        other => format!("{:?}", other),
    }
}

/// The iptables table that a chain of shorewallng's table belongs to, by
/// its name ([`super::names`]): the chains that the writer adds of its own
/// go with the table of the chains they serve (`ct/` with raw, `mark/` and
/// `tproxy/` with mangle); any other name is a filter chain.
pub fn iptables_table(nft_name: &str) -> Table {
    if let Some((t, _)) = super::names::parse_chain_name(nft_name) {
        return t;
    }
    if nft_name.starts_with("ct/") {
        Table::Raw
    } else if nft_name.starts_with("mark/") || nft_name.starts_with("tproxy/") {
        Table::Mangle
    } else {
        Table::Filter
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SMALL: &str = r#"{"nftables": [{"metainfo": {"version": "1.0.9", "release_name": "Old Doc Yak #3", "json_schema_version": 1}},
        {"table": {"family": "ip", "name": "shorewallng", "handle": 7}},
        {"chain": {"family": "ip", "table": "shorewallng", "name": "INPUT", "handle": 1, "type": "filter", "hook": "input", "prio": 0, "policy": "drop"}},
        {"chain": {"family": "ip", "table": "shorewallng", "name": "net-fw", "handle": 2}},
        {"chain": {"family": "ip", "table": "other", "name": "x", "handle": 1}},
        {"rule": {"family": "ip", "table": "shorewallng", "chain": "INPUT", "handle": 4, "comment": "a \"quoted\" é", "expr": [{"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": "lo"}}, {"counter": {"packets": 12, "bytes": 3400}}, {"accept": null}]}},
        {"rule": {"family": "ip", "table": "shorewallng", "chain": "INPUT", "handle": 5, "expr": [{"jump": {"target": "net-fw"}}]}},
        {"set": {"family": "ip", "name": "SW_DBL4", "table": "shorewallng", "type": "ipv4_addr", "handle": 3, "flags": ["timeout"], "elem": [{"elem": {"val": "10.0.0.1", "timeout": 3600, "expires": 3599}}, "10.0.0.2"]}},
        {"map": {"family": "ip", "name": "m", "table": "shorewallng", "type": "ipv4_addr", "map": "verdict", "handle": 9}},
        {"counter": {"family": "ip", "name": "web", "table": "shorewallng", "handle": 8, "packets": 1, "bytes": 60}},
        {"ct helper": {"family": "ip", "name": "ftp", "table": "shorewallng", "type": "ftp", "protocol": "tcp", "l3proto": "ip"}}
        ]}"#;

    #[test]
    fn items_are_read() {
        let l = Listing::read(SMALL).unwrap();
        assert_eq!((l.version.as_deref(), l.schema, l.others), (Some("1.0.9"), Some(1), 1));
        assert!(l.has_table("ip", "shorewallng") && !l.has_table("ip6", "shorewallng"));
        let chains: Vec<&ChainItem> = l.chains("ip", "shorewallng").collect();
        assert_eq!(chains.len(), 2);
        assert_eq!((chains[0].kind.as_deref(), chains[0].hook.as_deref(), chains[0].prio, chains[0].policy.as_deref()), (Some("filter"), Some("input"), Some(0), Some("drop")));
        assert_eq!((chains[1].name.as_str(), chains[1].kind.as_deref(), chains[1].prio), ("net-fw", None, None));
        let rules: Vec<&RuleItem> = l.rules("ip", "shorewallng").collect();
        assert_eq!(rules[0].comment.as_deref(), Some("a \"quoted\" é"));
        assert_eq!((rules[0].handle, rules[0].counter, rules[0].expr.len()), (Some(4), Some((12, 3400)), 3));
        assert_eq!((rules[1].handle, rules[1].counter, rules[1].comment.as_deref()), (Some(5), None, None));
        let sets: Vec<&SetItem> = l.sets("ip", "shorewallng").collect();
        assert_eq!((sets[0].name.as_str(), sets[0].item, sets[0].elements.len()), ("SW_DBL4", "set", 2));
        assert_eq!(sets[0].elements[0].get("elem").and_then(|e| e.str_of("val")), Some("10.0.0.1"));
        assert_eq!((sets[1].name.as_str(), sets[1].item, sets[1].elements.len()), ("m", "map", 0));
        let c: Vec<&CounterItem> = l.counters("ip", "shorewallng").collect();
        assert_eq!((c[0].name.as_str(), c[0].packets, c[0].bytes), ("web", Some(1), Some(60)));
    }

    #[test]
    fn empty_and_wrong_documents() {
        assert_eq!(Listing::read(""), Ok(Listing::default()));
        assert_eq!(Listing::read("\n"), Ok(Listing::default()));
        assert_eq!(Listing::read("{\"nftables\": []}"), Ok(Listing::default()));
        assert_eq!(Listing::read("[]"), Err(ListingError::NotAListing));
        assert_eq!(Listing::read("{\"nftables\": {}}"), Err(ListingError::NotAListing));
        assert!(matches!(Listing::read("{\"nftables\": ["), Err(ListingError::Json(_))));
        assert_eq!(Listing::read("[]").unwrap_err().to_string(), "not an nftables listing");
        // an item that is not one kind and its fields, and fields of other types
        let l = Listing::read(r#"{"nftables": [7, {"a": 1, "b": 2}, {"chain": {"name": 3, "prio": "x", "handle": -1}}]}"#).unwrap();
        assert_eq!(l.others, 2);
        let Item::Chain(c) = &l.items[0] else { panic!() };
        assert_eq!((c.name.as_str(), c.prio, c.handle), ("", None, None));
    }

    /// The fixtures: nft's listings of tables that the writer wrote, as nft
    /// 1.0.9 gives them (captured by `make test-nft`), and as nft 1.1.6
    /// would give them (hand-made from libnftables-json(5), not captured).
    fn fixture(version: &str, name: &str) -> Listing {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/nft-json").join(version);
        Listing::read(&std::fs::read_to_string(dir.join(name)).unwrap()).unwrap()
    }

    /// The counts of chains, base chains, rules, rules with a comment,
    /// sets and named counters of shorewallng's table.
    fn counts(l: &Listing) -> [usize; 6] {
        let t = ("ip", "shorewallng");
        [
            l.chains(t.0, t.1).count(),
            l.chains(t.0, t.1).filter(|c| c.hook.is_some()).count(),
            l.rules(t.0, t.1).count(),
            l.rules(t.0, t.1).filter(|r| r.comment.is_some()).count(),
            l.sets(t.0, t.1).count(),
            l.counters(t.0, t.1).count(),
        ]
    }

    #[test]
    fn nft_1_0_9_listings() {
        let l = fixture("nft-1.0.9", "v4-two-interfaces.table.json");
        assert_eq!((l.version.as_deref(), l.schema, l.others), (Some("1.0.9"), Some(1), 0));
        assert_eq!(counts(&l), [23, 5, 98, 5, 1, 0]);
        // every rule has a handle and an unused counter
        assert!(l.rules("ip", "shorewallng").all(|r| r.handle.is_some() && r.counter == Some((0, 0))));
        let base: Vec<(&str, &str, i64)> = l.chains("ip", "shorewallng").filter_map(|c| Some((c.name.as_str(), c.hook.as_deref()?, c.prio?))).collect();
        assert_eq!(base, [("nat/POSTROUTING", "postrouting", 100), ("mangle/FORWARD", "forward", -150), ("INPUT", "input", 0), ("FORWARD", "forward", 0), ("OUTPUT", "output", 0)]);
        // `nft -j list chains` lists the same chains, without rules
        let c = fixture("nft-1.0.9", "v4-two-interfaces.chains.json");
        assert_eq!(c.chains("ip", "shorewallng").map(|c| &c.name).collect::<Vec<_>>(), l.chains("ip", "shorewallng").map(|c| &c.name).collect::<Vec<_>>());
        assert_eq!(c.rules("ip", "shorewallng").count(), 0);

        let sets = fixture("nft-1.0.9", "sets.table.json");
        assert_eq!(counts(&sets), [19, 4, 83, 1, 8, 0]);
        let elements: usize = sets.sets("ip", "shorewallng").map(|s| s.elements.len()).sum();
        assert!(elements > 5, "{}", elements);
        let nfacct = fixture("nft-1.0.9", "accounting-nfacct.table.json");
        assert_eq!(counts(&nfacct), [24, 4, 110, 0, 1, 4]);
        // a rule that counts in named counters and in itself
        assert!(nfacct.rules("ip", "shorewallng").any(|r| r.expr.iter().any(|e| e.get("counter").and_then(Json::as_str) == Some("nfacct.cnt2")) && r.counter == Some((0, 0))));
        let strings = fixture("nft-1.0.9", "strings.table.json");
        assert_eq!(strings.rules("ip", "shorewallng").filter_map(|r| r.comment.clone()).nth(2).as_deref(), Some("é ü 日本"));
    }

    #[test]
    fn nft_1_1_6_listings() {
        let l = fixture("nft-1.1.6-handmade", "table.json");
        assert_eq!((l.version.as_deref(), l.schema, l.others), (Some("1.1.6"), Some(1), 1));
        assert_eq!(counts(&l), [5, 3, 6, 1, 3, 1]);
        let rules: Vec<&RuleItem> = l.rules("ip", "shorewallng").collect();
        assert_eq!(rules[2].comment.as_deref(), Some("Needed ICMP types (RFC4890) é \\ 'q'"));
        assert_eq!(rules.iter().map(|r| r.counter).collect::<Vec<_>>(), [Some((0, 0)), Some((4, 336)), Some((10, 2000)), Some((1, 60)), Some((0, 0)), Some((1, 60))]);
        let prio: Vec<Option<i64>> = l.chains("ip", "shorewallng").map(|c| c.prio).collect();
        assert_eq!(prio, [Some(100), Some(0), Some(-150), None, None]);
        let dbl = l.sets("ip", "shorewallng").next().unwrap();
        assert_eq!(dbl.elements[1].get("elem").and_then(|e| e.get("expires")).and_then(Json::as_u64), Some(12));
        let c = l.counters("ip", "shorewallng").next().unwrap();
        assert_eq!((c.name.as_str(), c.packets, c.bytes), ("nfacct.web", Some(3), Some(180)));
        let chains = fixture("nft-1.1.6-handmade", "chains.json");
        assert_eq!(chains.chains("ip", "shorewallng").count(), 5);
        assert_eq!(chains.chains("ip6", "theirs").count(), 1);
    }

    /// Set flags, elements as text, rules without their counters.
    #[test]
    fn sets_elements_and_rules() {
        let l = Listing::read(r#"{"nftables": [{"set": {"family": "ip", "name": "B", "table": "t", "type": "ipv4_addr", "handle": 2, "flags": ["interval", "timeout"], "elem": [{"elem": {"val": {"prefix": {"addr": "10.0.0.0", "len": 8}}, "timeout": 3600, "expires": 3599}}, {"range": ["172.16.0.1", "172.16.0.9"]}, "192.168.1.1"]}},
            {"set": {"family": "ip", "name": "C", "table": "t", "type": "ipv4_addr . inet_service", "flags": "timeout", "elem": [{"concat": ["10.0.0.1", 22]}]}},
            {"set": {"family": "ip", "name": "D", "table": "t", "type": "ipv4_addr"}},
            {"rule": {"family": "ip", "table": "t", "chain": "c", "handle": 4, "expr": [{"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": "1.2.3.4"}}, {"counter": {"packets": 1, "bytes": 2}}, {"counter": "nfacct.x"}, {"drop": null}]}}]}"#).unwrap();
        let sets: Vec<&SetItem> = l.sets("ip", "t").collect();
        assert_eq!(sets.iter().map(|s| s.flags.join(",")).collect::<Vec<_>>(), ["interval,timeout", "timeout", ""]);
        assert_eq!(sets[0].elements.iter().map(element_text).collect::<Vec<_>>(), ["10.0.0.0/8", "172.16.0.1-172.16.0.9", "192.168.1.1"]);
        assert_eq!(element_text(&sets[1].elements[0]), "10.0.0.1 . 22");
        let r = l.rules("ip", "t").next().unwrap();
        let kept: Vec<String> = r.uncounted().iter().map(|e| e.as_object().unwrap()[0].0.clone()).collect();
        assert_eq!(kept, ["match", "drop"]);
    }

    #[test]
    fn chains_belong_to_iptables_tables() {
        for (name, table) in [
            ("INPUT", Table::Filter),
            ("net-fw", Table::Filter),
            (".kreject", Table::Filter),
            (".kshorewallng", Table::Filter),
            ("nat/PREROUTING", Table::Nat),
            ("mangle/tcpre", Table::Mangle),
            ("raw/PREROUTING", Table::Raw),
            ("ct/PREROUTING", Table::Raw),
            ("mark/x", Table::Mangle),
            ("tproxy/y", Table::Mangle),
            ("UPnP", Table::Filter),
            ("a b", Table::Filter),
        ] {
            assert_eq!(iptables_table(name), table, "{}", name);
        }
    }
}
