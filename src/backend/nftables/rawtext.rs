// SPDX-License-Identifier: GPL-2.0-or-later
//! iptables text from the configuration (the text after `;;`, the text of
//! `IPTABLES(...)`/`IP6TABLES(...)`, the `-j` part of an INLINE rule) read
//! again for nftables.
//!
//! The compiler types a match or a target of such text when it is spelled
//! as the compiler itself writes it. iptables takes other spellings too, and
//! the compiler keeps those as text ([`Match::Module`], [`Target::Text`], a
//! header option with more words after its value, a conntrack option the
//! match does not have): long options abbreviated or under their other
//! names (`--ctstat`, `--weekdays`, `--source-ports`, `--hashlimit`,
//! `--to-ports`), `--name=value`, flag and type names in lower case
//! (`syn,ack`, `local`, `new`), a comment without quotes, a log prefix
//! before the other options of a log target, the protocol modules that only
//! name the protocol of `-p` (`-m udp`, `-m icmp`), CONNMARK's `--nfmask`
//! and `--ctmask`, MARK's and CONNMARK's `--set-xmark`. [`rule`] reads them
//! as iptables reads them and gives the rule with the typed forms that the
//! writer writes, or, for `-m pkttype` and a `--set-xmark` that is not a
//! `--set-mark`, with nftables text.
//!
//! Text with no nftables form is [`Missing::Untranslated`], an error that
//! names the text and the configuration line it comes from.
//!
//! nftables text from the configuration (`;;nft`, `NFT(...)`) reaches the
//! writer as iptables text as well ([`NFT_TEXT`]); [`nft_text`] gives it
//! back.

use super::matches::number;
use super::rules::Missing;
use crate::chains::matchtypes::CtField;
use crate::chains::targetargs;
use crate::chains::{emit, Header, Match, Rule, Target};
use crate::config::columns::{nft_text_of_words, nft_text_word, NFT_TEXT};

/// The nftables text that `m` holds, if it is nftables text from the
/// configuration.
pub fn nft_text(m: &Match) -> Option<String> {
    match m {
        Match::Module { module, args } if module == NFT_TEXT => Some(nft_text_of_words(args)),
        _ => None,
    }
}

/// The nftables text that the target `t` holds, if it is nftables text
/// from the configuration (`NFT(...)`).
pub fn nft_target_text(t: &Target) -> Option<String> {
    match t {
        Target::Text { name, opts } if name == NFT_TEXT => Some(nft_text_of_words(opts)),
        _ => None,
    }
}

/// nftables text as a match of a rule.
fn nft_match(text: &str) -> Match {
    Match::Module { module: NFT_TEXT.to_string(), args: nft_text_word(text) }
}

/// The rule `r` with its iptables text read again (see the module
/// documentation), or None when it has none to read.
pub fn rule(r: &Rule) -> Result<Option<Rule>, Missing> {
    let mut changed = false;
    let mut matches = Vec::with_capacity(r.matches.len());
    for m in &r.matches {
        match translate_match(m)? {
            Some(v) => {
                changed = true;
                matches.extend(v);
            }
            None => matches.push(m.clone()),
        }
    }
    let target = match &r.target {
        Target::Text { name, opts } if name != NFT_TEXT => {
            changed = true;
            translate_target(name, opts).ok_or_else(|| Missing::Untranslated(format!("-j {} {}", name, opts).trim_end().to_string()))?
        }
        t => t.clone(),
    };
    Ok(changed.then(|| Rule { matches, target, ..r.clone() }))
}

/// The iptables text of a match, for the error message.
fn text_of(m: &Match) -> String {
    let mut t = String::new();
    emit::format_match(m, &mut t);
    t.trim().to_string()
}

/// The matches that iptables text left as text gives, or None when `m` is
/// not such text.
fn translate_match(m: &Match) -> Result<Option<Vec<Match>>, Missing> {
    let untranslated = || Missing::Untranslated(text_of(m));
    match m {
        Match::Module { module, .. } if module == NFT_TEXT => Ok(None),
        // the SAME timeout, which is never written
        m if m.is_control() => Ok(None),
        Match::Module { module, args } => module_match(module, args).map(Some).ok_or_else(untranslated),
        Match::Header { opt, invert, value, tcp } if tcp.is_empty() && value.contains(' ') => {
            let (first, rest) = value.split_once(' ').unwrap_or((value, ""));
            // `-p 58 --icmpv6-type 1`, as the compiler writes the type of
            // a protocol: the writer writes it
            if *opt == Header::Proto && !invert && matches!(rest.split_once(' '), Some(("--icmp-type" | "--icmpv6-type", t)) if !t.contains(' ')) {
                return Ok(None);
            }
            let tail = canonical("tcp", rest).ok_or_else(untranslated)?;
            match Match::header(*opt, format!("{}{} {}", if *invert { "! " } else { "" }, first, tail)) {
                Match::Header { value, .. } if value.contains(' ') => Err(untranslated()),
                h => Ok(Some(vec![h])),
            }
        }
        Match::Conntrack { field: CtField::Other(_), .. } => module_match("conntrack", &emit::module_args(m)).map(Some).ok_or_else(untranslated),
        Match::CtTests(tests) if tests.iter().any(|t| matches!(t.field, CtField::Other(_))) => module_match("conntrack", &emit::module_args(m)).map(Some).ok_or_else(untranslated),
        _ => Ok(None),
    }
}

/// The long options of each module of iptables text that the compiler
/// types, as iptables takes them: `name` or `name>typed` when the typed
/// form has another name for it.
const MODULE_OPTIONS: &[(&str, &[&str])] = &[
    ("addrtype", &["src-type", "dst-type", "limit-iface-in", "limit-iface-out"]),
    ("comment", &["comment"]),
    ("connbytes", &["connbytes", "connbytes-dir", "connbytes-mode"]),
    ("connlimit", &["connlimit-upto", "connlimit-above", "connlimit-mask", "connlimit-saddr", "connlimit-daddr"]),
    ("connmark", &["mark"]),
    (
        "conntrack",
        &[
            "ctstate",
            "ctproto",
            "ctorigsrc",
            "ctorigdst",
            "ctreplsrc",
            "ctrepldst",
            "ctorigsrcport",
            "ctorigdstport",
            "ctreplsrcport",
            "ctrepldstport",
            "ctstatus",
            "ctexpire",
            "ctdir",
        ],
    ),
    ("dscp", &["dscp", "dscp-class"]),
    (
        "hashlimit",
        &[
            "hashlimit>hashlimit-upto",
            "hashlimit-upto",
            "hashlimit-above",
            "hashlimit-burst",
            "hashlimit-mode",
            "hashlimit-srcmask",
            "hashlimit-dstmask",
            "hashlimit-name",
            "hashlimit-htable-size",
            "hashlimit-htable-max",
            "hashlimit-htable-expire",
            "hashlimit-htable-gcinterval",
            "hashlimit-rate-match",
            "hashlimit-rate-interval",
        ],
    ),
    ("helper", &["helper"]),
    ("hl", &["hl-eq", "hl-lt", "hl-gt"]),
    ("iprange", &["src-range", "dst-range"]),
    ("ipv6header", &["header", "soft"]),
    ("length", &["length"]),
    ("limit", &["limit", "limit-burst"]),
    ("mac", &["mac-source"]),
    ("mark", &["mark"]),
    ("multiport", &["source-ports>sports", "sports", "destination-ports>dports", "dports", "ports"]),
    ("nfacct", &["nfacct-name"]),
    ("owner", &["uid-owner", "gid-owner", "socket-exists", "suppl-groups"]),
    ("physdev", &["physdev-in", "physdev-out", "physdev-is-in", "physdev-is-out", "physdev-is-bridged"]),
    ("pkttype", &["pkt-type"]),
    ("policy", &["dir", "pol", "strict", "reqid", "spi", "proto", "mode", "tunnel-src", "tunnel-dst", "next"]),
    ("realm", &["realm"]),
    ("recent", &["set", "rcheck", "update", "remove", "seconds", "reap", "hitcount", "rttl", "name", "rsource", "rdest", "mask"]),
    ("rpfilter", &["loose", "validmark", "accept-local", "invert"]),
    (
        "set",
        &[
            "match-set",
            "set>match-set",
            "return-nomatch",
            "update-counters",
            "update-subcounters",
            "packets-eq",
            "packets-lt",
            "packets-gt",
            "bytes-eq",
            "bytes-lt",
            "bytes-gt",
        ],
    ),
    ("socket", &["transparent", "nowildcard", "restore-skmark"]),
    ("state", &["state"]),
    ("statistic", &["mode", "probability", "every", "packet"]),
    ("tcp", &["source-port>sport", "sport", "destination-port>dport", "dport", "tcp-flags", "syn", "tcp-option"]),
    ("tcpmss", &["mss"]),
    ("time", &["datestart", "datestop", "timestart", "timestop", "monthdays>monthday", "weekdays>weekday", "contiguous", "kerneltz", "utc", "localtz"]),
    ("tos", &["tos"]),
    ("ttl", &["ttl-eq", "ttl-lt", "ttl-gt"]),
    // the protocol modules: their options are header options
    ("udp", &["source-port>sport", "sport", "destination-port>dport", "dport"]),
    ("sctp", &["source-port>sport", "sport", "destination-port>dport", "dport"]),
    ("dccp", &["source-port>sport", "sport", "destination-port>dport", "dport"]),
    ("icmp", &["icmp-type"]),
    ("icmp6", &["icmpv6-type"]),
];

/// The long options of the targets of iptables text that the compiler
/// types, as [`MODULE_OPTIONS`].
const TARGET_OPTIONS: &[(&str, &[&str])] = &[
    ("AUDIT", &["type"]),
    ("CLASSIFY", &["set-class"]),
    ("CONNMARK", &["set-xmark", "save-mark", "restore-mark", "nfmask", "ctmask", "mask", "set-mark", "and-mark", "or-mark", "xor-mark"]),
    ("CT", &["notrack", "helper", "ctevents", "expevents", "zone", "zone-orig", "zone-reply", "timeout"]),
    ("DNAT", &["to-destination", "random", "persistent"]),
    ("DSCP", &["set-dscp", "set-dscp-class"]),
    ("HL", &["hl-set", "hl-dec", "hl-inc"]),
    ("LOG", &["log-level", "log-prefix", "log-tcp-sequence", "log-tcp-options", "log-ip-options", "log-uid", "log-macdecode"]),
    ("MARK", &["set-xmark", "set-mark", "and-mark", "or-mark", "xor-mark"]),
    ("MASQUERADE", &["to-ports", "random", "random-fully"]),
    ("NETMAP", &["to"]),
    ("NFLOG", &["nflog-group", "nflog-prefix", "nflog-range", "nflog-size", "nflog-threshold"]),
    ("NFQUEUE", &["queue-num", "queue-balance", "queue-bypass", "fail-open", "queue-cpu-fanout"]),
    ("REDIRECT", &["to-ports>to-port", "random"]),
    ("REJECT", &["reject-with"]),
    ("SET", &["add-set", "del-set", "exist", "timeout"]),
    ("SNAT", &["to-source", "random", "random-fully", "persistent"]),
    ("TCPMSS", &["set-mss", "clamp-mss-to-pmtu"]),
    ("TCPOPTSTRIP", &["strip-options"]),
    ("TEE", &["gateway", "oif"]),
    ("TOS", &["set-tos", "and-tos", "or-tos", "xor-tos"]),
    ("TPROXY", &["on-port", "on-ip", "tproxy-mark"]),
    ("TTL", &["ttl-set", "ttl-dec", "ttl-inc"]),
];

/// The words of iptables text as iptables gets them from the shell: split
/// at white space outside double quotes (the quotes kept), and
/// `--name=value` as two words.
fn words(text: &str) -> Option<Vec<String>> {
    let mut out = Vec::new();
    let mut word = String::new();
    let mut quoted = false;
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                quoted = !quoted;
                word.push(c);
            }
            '\\' if quoted => {
                word.push(c);
                word.push(chars.next()?);
            }
            c if c.is_whitespace() && !quoted => {
                if !word.is_empty() {
                    out.push(std::mem::take(&mut word));
                }
            }
            c => word.push(c),
        }
    }
    if quoted {
        return None;
    }
    if !word.is_empty() {
        out.push(word);
    }
    Some(
        out.into_iter()
            .flat_map(|w| match w.strip_prefix("--").and_then(|n| n.split_once('=')) {
                Some((n, v)) if !n.contains('"') => vec![format!("--{}", n), v.to_string()],
                _ => vec![w],
            })
            .collect(),
    )
}

/// The option `name` (without `--`) of an option list as iptables'
/// option parser finds it: the option of that name, or the only one that
/// it abbreviates. Gives the name of the typed form.
fn option<'a>(options: &[&'a str], name: &str) -> Option<&'a str> {
    let split = |o: &'a str| o.split_once('>').unwrap_or((o, o));
    if let Some((_, typed)) = options.iter().map(|o| split(o)).find(|(n, _)| *n == name) {
        return Some(typed);
    }
    let mut found = options.iter().map(|o| split(o)).filter(|(n, _)| !name.is_empty() && n.starts_with(name)).map(|(_, t)| t);
    let first = found.next()?;
    found.all(|t| t == first).then_some(first)
}

/// The arguments of the module `module`, as iptables reads them, spelled
/// as the compiler writes them (one space between words), or None.
fn canonical(module: &str, args: &str) -> Option<String> {
    let options = MODULE_OPTIONS.iter().find(|(m, _)| *m == module)?.1;
    let ws = words(args)?;
    let mut out: Vec<String> = Vec::with_capacity(ws.len());
    let mut i = 0;
    while i < ws.len() {
        let w = &ws[i];
        i += 1;
        let Some(name) = w.strip_prefix("--") else {
            out.push(w.clone());
            continue;
        };
        let typed = option(options, name)?;
        out.push(format!("--{}", typed));
        // values that iptables reads in any case, and a comment without quotes
        let upper = |ws: &[String], at: usize| ws.get(at).map(|v| v.to_ascii_uppercase());
        match (module, typed) {
            ("tcp", "tcp-flags") => {
                out.extend(upper(&ws, i));
                out.extend(upper(&ws, i + 1));
                i += 2;
            }
            ("addrtype", "src-type" | "dst-type") | ("conntrack", "ctstate" | "ctstatus") | ("state", "state") => {
                out.extend(upper(&ws, i));
                i += 1;
            }
            ("comment", "comment") => {
                let v = ws.get(i)?;
                out.push(if v.starts_with('"') { v.clone() } else { format!("\"{}\"", v) });
                i += 1;
            }
            _ => {}
        }
    }
    Some(out.join(" "))
}

/// The matches of `-m <module> <args>` of iptables text, or None.
fn module_match(module: &str, args: &str) -> Option<Vec<Match>> {
    let text = canonical(module, args)?;
    match module {
        "udp" | "sctp" | "dccp" | "icmp" | "icmp6" => protocol_options(&text),
        "pkttype" => pkttype(&text).map(|m| vec![m]),
        _ => match Match::of(module, &text) {
            Match::Module { .. } => None,
            m => Some(vec![m]),
        },
    }
}

/// The options of a protocol module (`-m udp --dport 53`): header options.
fn protocol_options(text: &str) -> Option<Vec<Match>> {
    let mut out = Vec::new();
    let mut ws = text.split_whitespace();
    while let Some(mut w) = ws.next() {
        let invert = w == "!";
        if invert {
            w = ws.next()?;
        }
        let opt = match w.strip_prefix("--")? {
            "sport" => Header::Sport,
            "dport" => Header::Dport,
            "icmp-type" => Header::IcmpType,
            "icmpv6-type" => Header::Icmpv6Type,
            _ => return None,
        };
        let value = ws.next().filter(|v| !v.starts_with('-') && *v != "!")?;
        out.push(Match::Header { opt, invert, value: value.to_string(), tcp: Vec::new() });
    }
    Some(out)
}

/// `-m pkttype --pkt-type <type>`: the type of the packet's link-layer
/// destination.
fn pkttype(text: &str) -> Option<Match> {
    let ws: Vec<&str> = text.split_whitespace().collect();
    let (invert, value) = match ws.as_slice() {
        ["--pkt-type", v] => (false, *v),
        ["!", "--pkt-type", v] => (true, *v),
        _ => return None,
    };
    let t = match value.to_ascii_lowercase().as_str() {
        "unicast" | "host" => "host",
        "broadcast" => "broadcast",
        "multicast" => "multicast",
        "otherhost" => "other",
        _ => return None,
    };
    Some(nft_match(&format!("meta pkttype {}{}", if invert { "!= " } else { "" }, t)))
}

/// The target `-j <name> <opts>` of iptables text, typed, or as nftables
/// text; None when it has no nftables form.
fn translate_target(name: &str, opts: &str) -> Option<Target> {
    let options = TARGET_OPTIONS.iter().find(|(t, _)| *t == name)?.1;
    // the options, each with the words after it
    let mut list: Vec<(String, Vec<String>)> = Vec::new();
    for w in words(opts)? {
        match w.strip_prefix("--") {
            Some(n) => list.push((option(options, n)?.to_string(), Vec::new())),
            None => list.last_mut()?.1.push(w),
        }
    }
    let get = |list: &[(String, Vec<String>)], n: &str| list.iter().find(|(o, _)| o == n).map(|(_, v)| v.join(" "));
    match name {
        // the prefix last
        "LOG" | "NFLOG" => list.sort_by_key(|(o, _)| o.ends_with("-prefix")),
        "TEE" | "TCPOPTSTRIP" => return nft_target(name, &list),
        "MARK" | "CONNMARK" => {
            if let Some(v) = get(&list, "set-xmark") {
                if list.len() != 1 {
                    return None;
                }
                return xmark(name, &v);
            }
            if name == "CONNMARK" {
                let (nf, ct) = (get(&list, "nfmask"), get(&list, "ctmask"));
                if nf.is_some() || ct.is_some() {
                    if nf != ct || get(&list, "mask").is_some() {
                        return None;
                    }
                    list.retain(|(o, _)| o != "nfmask" && o != "ctmask");
                    list.push(("mask".to_string(), vec![nf?]));
                }
                // the copy first, then its mask
                list.sort_by_key(|(o, _)| o == "mask");
            }
        }
        _ => {}
    }
    let text = list.iter().map(|(o, v)| if v.is_empty() { format!("--{}", o) } else { format!("--{} {}", o, v.join(" ")) }).collect::<Vec<_>>().join(" ");
    targetargs::read(name, &text)
}

/// TEE and TCPOPTSTRIP, which have no typed form, as nftables text: TEE
/// `--gateway A [--oif I]` is `dup to A [device "I"]` (nft takes the
/// interface's index when it loads the rule, so the interface must exist
/// then), TCPOPTSTRIP `--strip-options a,b` is a `reset tcp option`
/// statement for each option.
fn nft_target(name: &str, list: &[(String, Vec<String>)]) -> Option<Target> {
    let one = |o: &str| -> Option<Option<&str>> {
        match list.iter().filter(|(n, _)| n == o).collect::<Vec<_>>().as_slice() {
            [] => Some(None),
            [(_, v)] if v.len() == 1 => Some(Some(v[0].as_str())),
            _ => None,
        }
    };
    let text = if name == "TEE" {
        let gw = one("gateway")?.filter(|g| g.parse::<std::net::IpAddr>().is_ok())?;
        match one("oif")? {
            Some(i) if i.chars().all(|c| c.is_ascii_alphanumeric() || "._-@".contains(c)) => format!("dup to {} device \"{}\"", gw, i),
            Some(_) => return None,
            None => format!("dup to {}", gw),
        }
    } else {
        let opts = one("strip-options")??;
        let each: Option<Vec<String>> = opts
            .split(',')
            .map(|o| {
                let n = match o {
                    "mss" => "maxseg",
                    "wscale" => "window",
                    "sack-permitted" => "sack-perm",
                    "sack" => "sack",
                    "timestamp" => "timestamp",
                    "md5" => "md5sig",
                    n => return n.parse::<u8>().ok().map(|n| format!("reset tcp option {}", n)),
                };
                Some(format!("reset tcp option {}", n))
            })
            .collect();
        each?.join(" ")
    };
    Some(Target::Text { name: NFT_TEXT.to_string(), opts: nft_text_word(&text) })
}

/// MARK or CONNMARK `--set-xmark value[/mask]`: the bits of the mask
/// cleared, then the value XORed in. A `--set-mark` when the value has no
/// bit outside the mask; else nftables text.
fn xmark(name: &str, v: &str) -> Option<Target> {
    let (value, mask) = match v.split_once('/') {
        Some((value, mask)) => (number(value)?, number(mask)?),
        None => (number(v)?, u32::MAX),
    };
    if value & !mask == 0 {
        let set = if mask == u32::MAX { format!("{:#x}", value) } else { format!("{:#x}/{:#x}", value, mask) };
        return targetargs::read(name, &format!("--set-mark {}", set));
    }
    let what = if name == "MARK" { "meta mark" } else { "ct mark" };
    Some(Target::Text { name: NFT_TEXT.to_string(), opts: nft_text_word(&format!("{} set {} & {:#x} ^ {:#x}", what, what, !mask, value)) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chains::transform;

    /// The rule of iptables text `text` read again, as the matches' and
    /// target's iptables text (nftables text shown as `nft{...}`).
    fn read(text: &str) -> Result<String, Missing> {
        let p = transform(text, true).unwrap();
        let mut r = Rule { matches: p.matches, ..Default::default() };
        if let Some((j, t, o)) = p.jump {
            r.jump = Some(j);
            r.target = Target::read(&t, &o);
        }
        let r = rule(&r)?.unwrap_or(r);
        let mut out: Vec<String> = r.matches.iter().map(|m| nft_text(m).map(|t| format!("nft{{{}}}", t)).unwrap_or_else(|| text_of(m))).collect();
        match nft_target_text(&r.target) {
            Some(t) => out.push(format!("-j nft{{{}}}", t)),
            None if r.jump.is_some() => out.push(format!("-j {} {}", r.target.name(), emit::target_args(&r.target)).trim_end().to_string()),
            None => {}
        }
        Ok(out.join(" "))
    }

    fn untranslated(text: &str) -> String {
        match read(text) {
            Err(Missing::Untranslated(t)) => t,
            other => panic!("{}: {:?}", text, other),
        }
    }

    /// iptables' other spellings give the typed forms the compiler writes.
    #[test]
    fn matches_read_as_iptables_reads_them() {
        for (text, typed) in [
            ("-m conntrack --ctexp 10:20", "-m conntrack --ctexpire 10:20"),
            ("-m conntrack --ctstate=NEW", "-m conntrack --ctstate NEW"),
            ("-m conntrack --ctorigdst 1.2.3.4 --ctdi REPLY", "-m conntrack --ctorigdst 1.2.3.4 --ctdir REPLY"),
            ("-m time --weekdays Mon,Tue --timestart 08:00", "-m time --weekday Mon,Tue --timestart 08:00"),
            ("-m time ! --monthdays 1,15", "-m time ! --monthday 1,15"),
            ("-m multiport --source-ports 1024:2000", "-m multiport --sports 1024:2000"),
            ("-m multiport --destination-port 80,443", "-m multiport --dports 80,443"),
            ("-m hashlimit --hashlimit 5/min --hashlimit-mode srcip --hashlimit-name x", "-m hashlimit --hashlimit-upto 5/min --hashlimit-mode srcip --hashlimit-name x"),
            ("-m addrtype --dst-type local", "-m addrtype --dst-type LOCAL"),
            ("-m addrtype --dst LOCAL", "-m addrtype --dst-type LOCAL"),
            ("-m comment --comment hello", "-m comment --comment \"hello\""),
            ("-m tcp --tcp-flags syn,ack syn", "-m tcp --tcp-flags SYN,ACK SYN"),
            ("-m tcp --source-port 1024", "-m tcp --sport 1024"),
            ("-m set --set s1 src", "-m set --match-set s1 src"),
            ("-m recent --name r1 --rcheck --sec 60", "-m recent --name r1 --rcheck --seconds 60"),
            ("-p 6 --dport 22 --tcp-flags syn,rst syn", "-p 6 --dport 22 --tcp-flags SYN,RST SYN"),
            ("-p 6 ! --syn", "-p 6 ! --syn"),
        ] {
            assert_eq!(read(text).unwrap(), typed, "{}", text);
        }
    }

    /// The protocol modules give header options; `-m pkttype` nftables
    /// text.
    #[test]
    fn protocol_modules_and_pkttype() {
        assert_eq!(read("-p udp -m udp --dport 53").unwrap(), "-p udp --dport 53");
        assert_eq!(read("-p udp -m udp --source-port 53").unwrap(), "-p udp --sport 53");
        assert_eq!(read("-p udp -m udp ! --dport 53").unwrap(), "-p udp ! --dport 53");
        assert_eq!(read("-p icmp -m icmp --icmp-type echo-request").unwrap(), "-p icmp --icmp-type echo-request");
        assert_eq!(read("-p 58 -m icmp6 --icmpv6-type 128").unwrap(), "-p 58 --icmpv6-type 128");
        // the type of a protocol as the compiler writes it is left as it is
        let m = Match::header(Header::Proto, "58 --icmpv6-type 1");
        assert_eq!(translate_match(&m), Ok(None));
        // and so is the SAME timeout
        assert_eq!(translate_match(&Match::module("t", "300")), Ok(None));
        assert_eq!(read("-m pkttype --pkt-type broadcast").unwrap(), "nft{meta pkttype broadcast}");
        assert_eq!(read("-m pkttype ! --pkt-type unicast").unwrap(), "nft{meta pkttype != host}");
        assert_eq!(untranslated("-m pkttype --pkt-type loopback"), "-m pkttype --pkt-type loopback");
        assert_eq!(untranslated("-p sctp -m sctp --chunk-types any INIT"), "-m sctp --chunk-types any INIT");
    }

    /// Targets: other option orders and spellings, `--set-xmark`,
    /// `--nfmask`/`--ctmask`.
    #[test]
    fn targets_read_as_iptables_reads_them() {
        for (text, typed) in [
            ("-j LOG --log-prefix \"x y \" --log-level 4", "-j LOG --log-level 4 --log-prefix \"x y \""),
            ("-j LOG --log-prefix=\"x\" --log-uid", "-j LOG --log-uid --log-prefix \"x\""),
            ("-j NFLOG --nflog-prefix \"x\" --nflog-group 2", "-j NFLOG --nflog-group 2 --nflog-prefix \"x\""),
            ("-j MARK --set-xmark 0x13/0xff", "-j MARK --set-mark 0x13/0xff"),
            ("-j MARK --set-xmark 0x1/0xffffffff", "-j MARK --set-mark 0x1"),
            ("-j MARK --set-xmark 7", "-j MARK --set-mark 0x7"),
            ("-j CONNMARK --set-xmark 0x5/0xff", "-j CONNMARK --set-mark 0x5/0xff"),
            ("-j CONNMARK --restore-mark --nfmask 0xff --ctmask 0xff", "-j CONNMARK --restore-mark --mask 0xff"),
            ("-j CONNMARK --mask 0xff --save-mark", "-j CONNMARK --save-mark --mask 0xff"),
            ("-j REDIRECT --to-ports 3128", "-j REDIRECT --to-port 3128"),
            ("-j DNAT --to 1.2.3.4:80", "-j DNAT --to-destination 1.2.3.4:80"),
            ("-j REJECT --reject tcp-reset", "-j REJECT --reject-with tcp-reset"),
        ] {
            assert_eq!(read(text).unwrap(), typed, "{}", text);
        }
        assert_eq!(read("-j MARK --set-xmark 0x100/0xff").unwrap(), "-j nft{meta mark set meta mark & 0xffffff00 ^ 0x100}");
        assert_eq!(read("-j CONNMARK --set-xmark 0x3/0x1").unwrap(), "-j nft{ct mark set ct mark & 0xfffffffe ^ 0x3}");
        assert_eq!(untranslated("-j CONNMARK --restore-mark --nfmask 0xff --ctmask 0xf"), "-j CONNMARK --restore-mark --nfmask 0xff --ctmask 0xf");
        assert_eq!(read("-j TEE --gateway 1.2.3.4").unwrap(), "-j nft{dup to 1.2.3.4}");
        assert_eq!(read("-j TEE --gate 2001:db8::1 --oif eth1").unwrap(), "-j nft{dup to 2001:db8::1 device \"eth1\"}");
        assert_eq!(read("-j TCPOPTSTRIP --strip-options mss,sack-permitted,timestamp,wscale,sack,md5,30").unwrap(), "-j nft{reset tcp option maxseg reset tcp option sack-perm reset tcp option timestamp reset tcp option window reset tcp option sack reset tcp option md5sig reset tcp option 30}");
        assert_eq!(untranslated("-j TEE --gateway host.example"), "-j TEE --gateway host.example");
        assert_eq!(untranslated("-j TCPOPTSTRIP --strip-options nop"), "-j TCPOPTSTRIP --strip-options nop");
        assert_eq!(untranslated("-j MARK --set-xmark $M/0xff"), "-j MARK --set-xmark $M/0xff");
    }

    /// Text that has no nftables form is named in the error.
    #[test]
    fn untranslated_text() {
        assert_eq!(untranslated("-m u32 --u32 \"0>>22&0x3C@8=0\""), "-m u32 --u32 \"0>>22&0x3C@8=0\"");
        assert_eq!(untranslated("-m string --string foo --algo bm"), "-m string --string foo --algo bm");
        assert_eq!(untranslated("-p 6 --dport 22 -f"), "--dport 22 -f");
        assert_eq!(untranslated("-m conntrack --ctfoo 1"), "-m conntrack --ctfoo 1");
        // an abbreviation of several options
        assert_eq!(untranslated("-m conntrack --ctorig 1.2.3.4"), "-m conntrack --ctorig 1.2.3.4");
        assert_eq!(untranslated("-m conntrack --ctstat NEW"), "-m conntrack --ctstat NEW");
        assert_eq!(untranslated("-m time --weekdays Mon --bogus"), "-m time --weekdays Mon --bogus");
    }

    /// nftables text is left as it is.
    #[test]
    fn nftables_text_is_kept() {
        let m = crate::config::columns::nft_text_match("meta mark 0x1 ip saddr { 10.0.0.1, 10.0.0.2 }");
        assert_eq!(read(&format!("-p 6 {}", m)).unwrap(), "-p 6 nft{meta mark 0x1 ip saddr { 10.0.0.1, 10.0.0.2 }}");
        let p = transform(&format!("-p 6 {} -j ACCEPT", crate::config::columns::nft_text_match("- 100% \"a b\"")), true).unwrap();
        assert_eq!(nft_text(&p.matches[1]).as_deref(), Some("- 100% \"a b\""));
    }
}
