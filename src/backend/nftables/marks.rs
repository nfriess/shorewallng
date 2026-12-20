// SPDX-License-Identifier: GPL-2.0-or-later
//! The values that the bits of a mask of the packet mark or the connection
//! mark can hold, for copying those bits between the packet and its
//! connection on a kernel that cannot combine two run-time values in one
//! statement (see `super::targets`).
//!
//! Without the NFT_REG_BITWISE capability, CONNMARK `--save-mark` and
//! `--restore-mark` with `--mask M` are written as one rule per value `V`
//! that the bits of `M` can hold, with constants only:
//! `meta mark & M == V ct mark set ct mark & ~M | V`. The values come from
//! the configuration, before any rule is written ([`MarkValues::add_rule`],
//! [`MarkValues::add_load_provider`]): every change of a mark that a rule
//! makes (MARK and CONNMARK with constants, `--set-xmark`, the mark of
//! TPROXY, the constant part of IPMARK) and the marks that `distribute_load`
//! gives the connections of providers with `load=`. A packet starts with
//! the mark 0 and a connection with the connection mark 0; the values are
//! what those changes and the copies with a mask make of them, applied in
//! any order and any number of times ([`MarkValues::values`]), so a value
//! that the rules can make is never missed. A value that another program
//! gives a packet or a connection is not one of them, and is not copied.
//!
//! A change whose value is known only when the packet passes (IPMARK's
//! bits from the address, a shell variable, nftables text from the
//! configuration that sets a mark) makes the copies of the bits it changes
//! impossible without NFT_REG_BITWISE: [`MarkValues::values`] gives the
//! rule that makes it.

use super::matches::number;
use super::rawtext;
use crate::chains::targettypes::{ConnmarkSet, IpmarkOpt, MarkSet};
use crate::chains::{Rule, Target};

/// The most values that the bits of one mask may hold.
pub const MAX_VALUES: usize = 256;

/// A change of a mark (packet or connection) that a rule makes.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Op {
    /// `x & keep | or ^ xor`.
    Change { keep: u32, or: u32, xor: u32 },
    /// The bits of `mask` copied from the other mark.
    Copy(u32),
    /// The bits `bits` get a value known only when the packet passes:
    /// what makes it, for the error message.
    Unknown { bits: u32, by: String },
}

/// Why the values of the bits of a mask cannot be listed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unlisted {
    /// A rule gives the bits a value known only when the packet passes.
    Unknown(String),
    /// The bits can hold more than [`MAX_VALUES`] values.
    TooMany,
}

/// The changes of the marks that the rules make, and the values that they
/// give the bits of each mask.
#[derive(Debug, Default)]
pub struct MarkValues {
    ops: Vec<Op>,
    /// The values found so far, by mask.
    found: Vec<(u32, Result<Vec<u32>, Unlisted>)>,
}

/// The change of `v` (`value` or `value/mask`) when it sets the bits of
/// the mask to the value; `by` names the rule.
fn set_op(v: &str, by: impl Fn() -> String) -> Vec<Op> {
    match v.split_once('/') {
        None => match number(v) {
            Some(value) => vec![Op::Change { keep: 0, or: value, xor: 0 }],
            None => vec![Op::Unknown { bits: u32::MAX, by: by() }],
        },
        Some((value, mask)) => match (number(value), number(mask)) {
            (Some(value), Some(mask)) => vec![Op::Change { keep: !mask, or: value & mask, xor: 0 }],
            (None, Some(mask)) => vec![Op::Change { keep: !mask, or: 0, xor: 0 }, Op::Unknown { bits: mask, by: by() }],
            _ => vec![Op::Unknown { bits: u32::MAX, by: by() }],
        },
    }
}

/// The change of `x & keep | or ^ xor` with a value `v` that may not be a
/// number.
fn op_with(v: &str, op: impl Fn(u32) -> Op, by: impl Fn() -> String) -> Op {
    match number(v) {
        Some(n) => op(n),
        None => Op::Unknown { bits: u32::MAX, by: by() },
    }
}

/// The changes of nftables text from the configuration: a mark set to a
/// constant (`meta mark set 0x5`), to itself with constants
/// (`ct mark set ct mark & 0xffffff00 ^ 0x13`, as `--set-xmark` is
/// written; `&`, `|` and `^` in any order), or to the other mark
/// (`ct mark set meta mark`); a mark set otherwise gets a value known only
/// when the packet passes.
fn nft_text_ops(text: &str, by: impl Fn() -> String) -> Vec<Op> {
    let words: Vec<&str> = text.split_whitespace().collect();
    let mut ops = Vec::new();
    for i in 0..words.len().saturating_sub(2) {
        if words[i + 1] != "mark" || words[i + 2] != "set" {
            continue;
        }
        let rest = &words[i + 3..];
        let op = match rest {
            [v, ..] if number(v).is_some() => number(v).map(|v| Op::Change { keep: 0, or: v, xor: 0 }),
            [w, "mark", tail @ ..] if *w == words[i] => {
                let (mut keep, mut or, mut xor) = (u32::MAX, 0u32, 0u32);
                let mut ok = true;
                let mut t = tail;
                while let [o @ ("&" | "|" | "^"), v, more @ ..] = t {
                    let Some(v) = number(v) else {
                        ok = false;
                        break;
                    };
                    match *o {
                        "&" => (keep, or, xor) = (keep & v, or & v, xor & v),
                        "|" => (keep, or, xor) = (keep & !v, or | v, xor & !v),
                        _ => xor ^= v,
                    }
                    t = more;
                }
                (ok && t.first().is_none_or(|w| !matches!(*w, "&" | "|" | "^" | ">>" | "<<"))).then_some(Op::Change { keep, or, xor })
            }
            [w, "mark", more @ ..] if matches!(*w, "meta" | "ct") && more.first().is_none_or(|w| !matches!(*w, "&" | "|" | "^" | ">>" | "<<")) => Some(Op::Copy(u32::MAX)),
            _ => None,
        };
        ops.push(op.unwrap_or_else(|| Op::Unknown { bits: u32::MAX, by: by() }));
    }
    ops
}

impl MarkValues {
    /// Before the rules are written: the changes of the marks that the
    /// rule `r` makes; `place` names where the rule is when it has no
    /// configuration line.
    pub fn add_rule(&mut self, r: &Rule, place: &str) {
        let translated = rawtext::rule(r).ok().flatten();
        let r = translated.as_ref().unwrap_or(r);
        let at = if r.origin.is_empty() { place } else { r.origin.as_str() };
        let by = |what: &'static str| move || format!("{} at {}", what, at);
        for m in &r.matches {
            if let Some(text) = rawtext::nft_text(m) {
                self.ops.extend(nft_text_ops(&text, by("nftables text")));
            }
        }
        match &r.target {
            Target::Mark(m) => {
                let by = by("MARK");
                match m {
                    MarkSet::Set(v) => self.ops.extend(set_op(v, by)),
                    MarkSet::And(v) => self.ops.push(op_with(v, |n| Op::Change { keep: n, or: 0, xor: 0 }, by)),
                    MarkSet::Or(v) => self.ops.push(op_with(v, |n| Op::Change { keep: u32::MAX, or: n, xor: 0 }, by)),
                    MarkSet::Xor(v) => self.ops.push(op_with(v, |n| Op::Change { keep: u32::MAX, or: 0, xor: n }, by)),
                }
            }
            Target::Connmark(c) => match c {
                ConnmarkSet::Set(v) => self.ops.extend(set_op(v, by("CONNMARK"))),
                ConnmarkSet::Save(mask) | ConnmarkSet::Restore(mask) => {
                    let mask = mask.as_deref().map_or(Some(u32::MAX), number);
                    match mask {
                        Some(m) => self.ops.push(Op::Copy(m)),
                        None => self.ops.push(Op::Unknown { bits: u32::MAX, by: by("CONNMARK")() }),
                    }
                }
            },
            Target::Tproxy(t) => {
                if let Some(v) = &t.mark {
                    self.ops.extend(set_op(v, by("TPROXY")));
                }
            }
            Target::Ipmark(opts) => {
                let (mut and, mut or) = (Some(u32::MAX), Some(0));
                for o in opts {
                    match o {
                        IpmarkOpt::AndMask(v) => and = number(v),
                        IpmarkOpt::OrMask(v) => or = number(v),
                        _ => {}
                    }
                }
                match (and, or) {
                    // the bits of the and-mask come from the address; the
                    // others are those of the or-mask
                    (Some(and), Some(or)) => {
                        self.ops.push(Op::Change { keep: 0, or, xor: 0 });
                        if and & !or != 0 {
                            self.ops.push(Op::Unknown { bits: and & !or, by: by("IPMARK")() });
                        }
                    }
                    _ => self.ops.push(Op::Unknown { bits: u32::MAX, by: by("IPMARK")() }),
                }
            }
            t => {
                if let Some(text) = rawtext::nft_target_text(t) {
                    self.ops.extend(nft_text_ops(&text, by("nftables text")));
                }
            }
        }
        self.found.clear();
    }

    /// Before the rules are written: `distribute_load` gives the
    /// connections of a provider with `load=` its mark `mark` in the bits
    /// of `mask`.
    pub fn add_load_provider(&mut self, mark: u32, mask: u32) {
        self.ops.push(Op::Change { keep: !mask, or: mark & mask, xor: 0 });
        self.found.clear();
    }

    /// The values that the bits of `mask` of a mark can hold, in
    /// ascending order (0 first).
    pub fn values(&mut self, mask: u32) -> Result<Vec<u32>, Unlisted> {
        if let Some((_, v)) = self.found.iter().find(|(m, _)| *m == mask) {
            return v.clone();
        }
        let v = self.list(mask);
        self.found.push((mask, v.clone()));
        v
    }

    fn list(&self, mask: u32) -> Result<Vec<u32>, Unlisted> {
        if let Some(by) = self.ops.iter().find_map(|o| match o {
            Op::Unknown { bits, by } if bits & mask != 0 => Some(by.clone()),
            _ => None,
        }) {
            return Err(Unlisted::Unknown(by));
        }
        let mut values = std::collections::BTreeSet::from([0u32]);
        loop {
            let mut next = values.clone();
            for op in &self.ops {
                match op {
                    Op::Change { keep, or, xor } => next.extend(values.iter().map(|x| ((x & keep | or) ^ xor) & mask)),
                    Op::Copy(m) => {
                        for a in &values {
                            next.extend(values.iter().map(|b| (a & !m | b & m) & mask));
                        }
                    }
                    Op::Unknown { .. } => {}
                }
                if next.len() > MAX_VALUES {
                    return Err(Unlisted::TooMany);
                }
            }
            if next.len() == values.len() {
                return Ok(values.into_iter().collect());
            }
            values = next;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chains::Jump;
    use crate::config::columns::{nft_text_word, NFT_TEXT};

    fn rule(name: &str, opts: &str, origin: &str) -> Rule {
        Rule { jump: Some(Jump::J), target: Target::read(name, opts), origin: origin.to_string(), ..Default::default() }
    }

    /// A rule with the nftables text `text` as its target.
    fn nft(text: &str) -> Rule {
        Rule { jump: Some(Jump::J), target: Target::Text { name: NFT_TEXT.to_string(), opts: nft_text_word(text) }, ..Default::default() }
    }

    fn values(rules: &[(&str, &str)]) -> MarkValues {
        let mut v = MarkValues::default();
        for (name, opts) in rules {
            v.add_rule(&rule(name, opts, "/etc/x/mangle:1"), "mangle chain tcpre");
        }
        v
    }

    /// Constants set in some bits give those values, and the combinations
    /// that the other bits' changes make with them.
    #[test]
    fn constants_and_their_combinations() {
        let mut v = values(&[("MARK", "--set-mark 0x100/0xff00"), ("MARK", "--set-mark 0x200/0xff00"), ("MARK", "--set-mark 0x1/0xff"), ("MARK", "--or-mark 0x2")]);
        assert_eq!(v.values(0xff00).unwrap(), [0, 0x100, 0x200]);
        assert_eq!(v.values(0xff).unwrap(), [0, 1, 2, 3]);
        assert_eq!(v.values(0xffff).unwrap(), [0, 1, 2, 3, 0x100, 0x101, 0x102, 0x103, 0x200, 0x201, 0x202, 0x203]);
        // and, xor, --set-xmark
        let mut v = values(&[("MARK", "--set-mark 0x7"), ("MARK", "--and-mark 0x3"), ("MARK", "--xor-mark 0x8")]);
        assert_eq!(v.values(0xf).unwrap(), [0, 3, 7, 8, 0xb, 0xf]);
        let mut v = values(&[("MARK", "--set-xmark 0x100/0xff")]);
        assert_eq!(v.values(0xfff).unwrap(), [0, 0x100]);
        // a full mark set without a mask
        let mut v = values(&[("MARK", "--set-mark 0x10203")]);
        assert_eq!(v.values(0xff00).unwrap(), [0, 0x200]);
    }

    /// The connection mark's values mix with the packet's through the
    /// copies with a mask.
    #[test]
    fn copies_mix_the_values() {
        let mut v = values(&[("CONNMARK", "--set-mark 0x30000/0xff0000"), ("MARK", "--set-mark 0x5/0xff"), ("CONNMARK", "--restore-mark --mask 0xff00"), ("CONNMARK", "--save-mark --mask 0xff")]);
        assert_eq!(v.values(0xff00ff).unwrap(), [0, 5, 0x30000, 0x30005]);
        let mut v = values(&[("TPROXY", "--on-port 3128 --tproxy-mark 0x200/0x200")]);
        assert_eq!(v.values(0x300).unwrap(), [0, 0x200]);
        let mut v = MarkValues::default();
        v.add_load_provider(0x100, 0xff00);
        v.add_load_provider(0x200, 0xff00);
        assert_eq!(v.values(0xff00).unwrap(), [0, 0x100, 0x200]);
        assert_eq!(v.values(0xff).unwrap(), [0]);
    }

    /// IPMARK: the bits from the address are not known; the bits of its
    /// or-mask, and those outside its and-mask, are.
    #[test]
    fn values_known_only_when_the_packet_passes() {
        let mut v = values(&[("IPMARK", "--addr src --and-mask 0xff --or-mask 0x100")]);
        assert_eq!(v.values(0xff00).unwrap(), [0, 0x100]);
        assert_eq!(v.values(0xff), Err(Unlisted::Unknown("IPMARK at /etc/x/mangle:1".into())));
        let mut v = values(&[("MARK", "--set-mark $M")]);
        assert_eq!(v.values(0x1), Err(Unlisted::Unknown("MARK at /etc/x/mangle:1".into())));
        let mut v = values(&[("MARK", "--set-mark $M/0xff")]);
        assert_eq!(v.values(0xff00).unwrap(), [0]);
        assert!(v.values(0x80).is_err());
        // a rule without a configuration line is named by its place
        let mut v = MarkValues::default();
        v.add_rule(&rule("MARK", "--or-mark $X", ""), "mangle chain tcpre");
        assert_eq!(v.values(0xff), Err(Unlisted::Unknown("MARK at mangle chain tcpre".into())));
        // nftables text that sets a mark otherwise than with constants
        let mut v = MarkValues::default();
        v.add_rule(&nft("meta mark set ip dscp"), "mangle chain tcpre");
        assert!(matches!(v.values(0xff), Err(Unlisted::Unknown(by)) if by.starts_with("nftables text")));
        let mut v = MarkValues::default();
        v.add_rule(&nft("meta mark set meta mark & 0xf0 | ip dscp"), "mangle chain tcpre");
        assert!(v.values(0xff).is_err());
        let mut v = MarkValues::default();
        v.add_rule(&nft("meta mark 0x5 accept"), "mangle chain tcpre");
        assert_eq!(v.values(0xff).unwrap(), [0]);
        // constants, and the mark with constants
        let mut v = MarkValues::default();
        for text in ["meta mark set 0x5 accept", "ct mark set ct mark & 0xffffff00 ^ 0x13", "meta mark set meta mark | 0x40 & 0x7f", "ct mark set meta mark"] {
            v.add_rule(&nft(text), "mangle chain tcpre");
        }
        assert_eq!(v.values(0xff).unwrap(), [0, 5, 0x13, 0x40, 0x45, 0x53]);
    }

    /// More than [`MAX_VALUES`] values: not listed.
    #[test]
    fn too_many_values() {
        let rules: Vec<(String, &str)> = (0..9).map(|b| (format!("--or-mark {:#x}", 1u32 << b), "")).collect();
        let mut v = MarkValues::default();
        for (opts, _) in &rules {
            v.add_rule(&rule("MARK", opts, "/etc/x/mangle:1"), "");
        }
        assert_eq!(v.values(0xff).unwrap().len(), 256);
        assert_eq!(v.values(0x1ff), Err(Unlisted::TooMany));
    }
}
