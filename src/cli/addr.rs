// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
// Modified for shorewallng since 2026.
//! `ipcalc`, `iprange` and `ipdecimal`, and the address helpers they use.
//!
//! The commands refuse malformed input with a usage error (exit status 2)
//! instead of computing an answer from it:
//!
//! - An address is exactly four `.`-separated octets. An octet is one to
//!   three decimal digits with a value of at most 255; a three-digit octet
//!   starts with 1 or 2, so `010` and `001` are refused, while a leading 0
//!   in a one- or two-digit octet is read as decimal (`08` is 8). Signs,
//!   blanks, empty octets and any other character are refused.
//! - A VLSM is one or more decimal digits with a value of at most 32
//!   (`/024` is 24).
//! - `ipcalc` shows the address and the VLSM of its `CIDR=` line in plain
//!   decimal (`08.0.0.1/024` is shown as `8.0.0.1/24`).
//! - A netmask is an address whose one bits are contiguous from the left.
//! - An `ipdecimal` integer is unsigned: decimal, hexadecimal after `0x` or
//!   `0X`, or octal after a leading 0 (`010` is 8, `08` is refused), with a
//!   value of at most 4294967295.
//! - An `iprange` range is two addresses joined by one `-`, the first not
//!   above the second.
//!
//! The arithmetic is unsigned 32-bit address arithmetic.

use super::{shown, CliError};
use std::net::Ipv4Addr;

/// The largest `ipdecimal` integer, the address 255.255.255.255.
const MAX_INTEGER: u64 = u32::MAX as u64;

/// One octet of an address: one to three decimal digits, a three-digit one
/// starting with 1 or 2, with a value of at most 255.
fn octet(x: &str) -> Option<u32> {
    let b = x.as_bytes();
    let shape = match b.len() {
        1 | 2 => b.iter().all(u8::is_ascii_digit),
        3 => matches!(b[0], b'1' | b'2') && b[1].is_ascii_digit() && b[2].is_ascii_digit(),
        _ => false,
    };
    let n: u32 = if shape { x.parse().ok()? } else { return None };
    (n < 256).then_some(n)
}

/// A dotted-quad address as an integer: exactly four octets (see [`octet`]).
pub fn decodeaddr(a: &str) -> Option<u32> {
    let mut fields = a.split('.');
    let mut n = 0u32;
    for _ in 0..4 {
        n = (n << 8) | octet(fields.next()?)?;
    }
    fields.next().is_none().then_some(n)
}

/// Whether `a` is a dotted-quad address that the commands accept.
pub fn valid_address(a: &str) -> bool {
    decodeaddr(a).is_some()
}

/// The dotted-quad form of an address.
pub fn encodeaddr(addr: u32) -> String {
    Ipv4Addr::from(addr).to_string()
}

/// The VLSM of a netmask; `None` when its one bits are not contiguous from
/// the left.
pub fn ip_vlsm(mask: u32) -> Option<u32> {
    let vlsm = mask.leading_ones();
    (mask == ip_netmask(vlsm)).then_some(vlsm)
}

/// The netmask of a VLSM (0..=32).
fn ip_netmask(vlsm: u32) -> u32 {
    u32::MAX.checked_shl(32 - vlsm).unwrap_or(0)
}

/// A VLSM: decimal digits with a value of at most 32.
fn parse_vlsm(v: &str) -> Result<u32, CliError> {
    if v.is_empty() {
        return Err(CliError::usage("Missing VLSM"));
    }
    match v.parse::<u32>() {
        Ok(n) if n <= 32 && v.bytes().all(|c| c.is_ascii_digit()) => Ok(n),
        _ => Err(CliError::usage(format!("Invalid VLSM: /{}", shown(v)))),
    }
}

/// The range `first`..=`last` as the smallest list of networks and hosts
/// that covers it; a single address is written without a VLSM.
fn ip_range(first: u32, last: u32) -> Vec<String> {
    let (mut first, end) = (u64::from(first), u64::from(last) + 1);
    let mut out = Vec::new();
    while first < end {
        // the largest block that starts at `first` and ends within the range
        let mut bits = 0u32;
        while bits < 32 && first % (2u64 << bits) == 0 && first + (2u64 << bits) <= end {
            bits += 1;
        }
        // invariant: first < end <= 2^32, so first fits in 32 bits
        let addr = encodeaddr(u32::try_from(first).expect("an address below 2^32"));
        out.push(if bits == 0 { addr } else { format!("{}/{}", addr, 32 - bits) });
        first += 1u64 << bits;
    }
    out
}

fn missing_argument() -> CliError {
    CliError::usage("Missing argument")
}

fn too_many(arg: &str) -> CliError {
    CliError::usage(format!("Too many arguments: {}", shown(arg)))
}

fn invalid_address(a: &str) -> CliError {
    CliError::usage(if a.is_empty() { "Missing IP address".to_string() } else { format!("Invalid IP address: {}", shown(a)) })
}

/// `ipcalc { <address>/<vlsm> | <address> <netmask> }`; `args` excludes the command.
pub fn ipcalc(args: &[String]) -> Result<Vec<String>, CliError> {
    let (address, n) = match args {
        [] => return Err(missing_argument()),
        [a] => {
            let (address, vlsm) = a.split_once('/').unwrap_or((a, ""));
            let decoded = decodeaddr(address).ok_or_else(|| invalid_address(address))?;
            (decoded, parse_vlsm(vlsm)?)
        }
        [address, mask] => {
            let decoded = decodeaddr(address).ok_or_else(|| invalid_address(address))?;
            if mask.is_empty() {
                return Err(CliError::usage("Missing net mask"));
            }
            let n = decodeaddr(mask).and_then(ip_vlsm).ok_or_else(|| CliError::usage(format!("Invalid net mask: {}", shown(mask))))?;
            (decoded, n)
        }
        [_, _, extra, ..] => return Err(too_many(extra)),
    };
    let netmask = ip_netmask(n);
    let network = address & netmask;
    Ok(vec![
        format!("   CIDR={}/{}", encodeaddr(address), n),
        format!("   NETMASK={}", encodeaddr(netmask)),
        format!("   NETWORK={}", encodeaddr(network)),
        format!("   BROADCAST={}", encodeaddr(network | !netmask)),
    ])
}

/// `iprange <address>-<address>`; the arguments are joined first, so
/// `iprange 10.0.0.1 - 10.0.0.9` works too.
pub fn iprange(args: &[String]) -> Result<Vec<String>, CliError> {
    if args.is_empty() {
        return Err(missing_argument());
    }
    let range: String = args.concat();
    let Some((a, b)) = range.split_once('-') else {
        return Err(CliError::usage(format!("Invalid IP address range: {}", shown(&range))));
    };
    let first = decodeaddr(a).ok_or_else(|| invalid_address(a))?;
    let last = decodeaddr(b).ok_or_else(|| invalid_address(b))?;
    if first > last {
        return Err(CliError::usage(format!("Invalid IP address range: {}", shown(&range))));
    }
    Ok(ip_range(first, last))
}

/// `ipdecimal { <address> | <integer> }`: an argument with a `.` is an
/// address, any other an integer.
pub fn ipdecimal(args: &[String]) -> Result<Vec<String>, CliError> {
    let a = match args {
        [] => return Err(missing_argument()),
        [a] => a,
        [_, extra, ..] => return Err(too_many(extra)),
    };
    if a.contains('.') {
        let n = decodeaddr(a).ok_or_else(|| invalid_address(a))?;
        return Ok(vec![format!("   {}", n)]);
    }
    let out_of_range = || CliError::usage(format!("Integer out of range (0 to {}): {}", MAX_INTEGER, shown(a)));
    let n = match unsigned_integer(a) {
        Some(n) => u32::try_from(n).map_err(|_| out_of_range())?,
        None => match a.strip_prefix('-').and_then(unsigned_integer) {
            Some(n) if n > 0 => return Err(out_of_range()),
            _ => return Err(CliError::usage(format!("Invalid integer: {}", shown(a)))),
        },
    };
    Ok(vec![format!("   {}", encodeaddr(n))])
}

/// An unsigned integer constant: decimal, hexadecimal after `0x`/`0X`, or
/// octal after a leading 0. A value above [`MAX_INTEGER`] is returned as
/// `MAX_INTEGER + 1`, so that it is reported as out of range rather than
/// malformed.
fn unsigned_integer(s: &str) -> Option<u64> {
    let (radix, digits) = if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        (16, h)
    } else if s.len() > 1 && s.starts_with('0') {
        (8, &s[1..])
    } else {
        (10, s)
    };
    if digits.is_empty() {
        return None;
    }
    let mut v: u64 = 0;
    for c in digits.chars() {
        let d = u64::from(c.to_digit(radix)?);
        v = (v * u64::from(radix) + d).min(MAX_INTEGER + 1);
    }
    Some(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    fn err(r: Result<Vec<String>, CliError>) -> String {
        let e = r.unwrap_err();
        assert_eq!(e.status(), 2, "{}", e.msg);
        e.msg
    }

    #[test]
    fn address_validation() {
        for a in ["192.168.1.1", "0.0.0.0", "255.255.255.255", "01.2.3.4", "08.09.00.0", "199.200.249.250"] {
            assert!(valid_address(a), "{}", a);
        }
        for a in [
            "", ".", "1.2.3", "1.2.3.4.5", "1.2.3.4.", ".1.2.3.4", "1..2.3", "1.2.3.", "256.1.1.1", "1.2.3.300", "010.1.1.1",
            "001.2.3.4", "1.2.3.x", "1.2.3.4x", " 1.2.3.4", "1.2.3.4 ", "+1.2.3.4", "1.-2.3.4", "1.2.3.0x1", "1.2.3.1234",
            "1.2.3.٣", "1.2.3.4/8",
        ] {
            assert!(!valid_address(a), "{:?}", a);
        }
    }

    #[test]
    fn encode_decode() {
        assert_eq!(decodeaddr("192.168.1.1"), Some(3232235777));
        assert_eq!(decodeaddr("0.0.0.0"), Some(0));
        assert_eq!(decodeaddr("255.255.255.255"), Some(u32::MAX));
        assert_eq!(decodeaddr("08.0.0.1"), Some(0x0800_0001));
        assert_eq!(decodeaddr("1.2.3.4.5"), None);
        assert_eq!(encodeaddr(3232235777), "192.168.1.1");
        assert_eq!(encodeaddr(u32::MAX), "255.255.255.255");
        assert_eq!(encodeaddr(0), "0.0.0.0");
    }

    #[test]
    fn vlsm_from_mask() {
        assert_eq!(ip_vlsm(0xffff_ff00), Some(24));
        assert_eq!(ip_vlsm(u32::MAX), Some(32));
        assert_eq!(ip_vlsm(0), Some(0));
        assert_eq!(ip_vlsm(0x8000_0000), Some(1));
        assert_eq!(ip_vlsm(0xff00_ff00), None);
        assert_eq!(ip_vlsm(0x0000_00ff), None);
        assert_eq!(ip_vlsm(0xffff_fffe), Some(31));
        assert_eq!(ip_vlsm(0x7fff_ffff), None);
    }

    #[test]
    fn ipcalc_forms() {
        let want = s(&["   CIDR=192.168.1.77/24", "   NETMASK=255.255.255.0", "   NETWORK=192.168.1.0", "   BROADCAST=192.168.1.255"]);
        assert_eq!(ipcalc(&s(&["192.168.1.77/24"])).unwrap(), want);
        assert_eq!(ipcalc(&s(&["192.168.1.77", "255.255.255.0"])).unwrap(), want);
        let z = ipcalc(&s(&["10.1.2.3/0"])).unwrap();
        assert_eq!(z[1], "   NETMASK=0.0.0.0");
        assert_eq!(z[2], "   NETWORK=0.0.0.0");
        assert_eq!(z[3], "   BROADCAST=255.255.255.255");
        let h = ipcalc(&s(&["10.1.2.3/32"])).unwrap();
        assert_eq!(h[1], "   NETMASK=255.255.255.255");
        assert_eq!(h[2], "   NETWORK=10.1.2.3");
        assert_eq!(h[3], "   BROADCAST=10.1.2.3");
        assert_eq!(ipcalc(&s(&["0.0.0.0/0"])).unwrap()[3], "   BROADCAST=255.255.255.255");
        assert_eq!(ipcalc(&s(&["255.255.255.255/32"])).unwrap()[2], "   NETWORK=255.255.255.255");
        assert_eq!(ipcalc(&s(&["10.1.2.3", "0.0.0.0"])).unwrap()[0], "   CIDR=10.1.2.3/0");
        assert_eq!(ipcalc(&s(&["10.1.2.3", "255.255.255.255"])).unwrap()[0], "   CIDR=10.1.2.3/32");
        // leading zeros are decimal, and the CIDR line shows plain decimal
        assert_eq!(ipcalc(&s(&["10.1.2.3/024"])).unwrap()[0], "   CIDR=10.1.2.3/24");
        assert_eq!(ipcalc(&s(&["10.0.0.08/00"])).unwrap()[0], "   CIDR=10.0.0.8/0");
        assert_eq!(ipcalc(&s(&["01.2.3.4", "255.255.0.0"])).unwrap()[0], "   CIDR=1.2.3.4/16");
        assert_eq!(ipcalc(&s(&["10.1.2.3/08"])).unwrap()[1], "   NETMASK=255.0.0.0");
    }

    #[test]
    fn ipcalc_errors() {
        for (a, msg) in [
            (&[][..], "Missing argument"),
            (&["1.2.3.4", "255.0.0.0", "x"], "Too many arguments: x"),
            (&["1.2.3.4"], "Missing VLSM"),
            (&["1.2.3.4/"], "Missing VLSM"),
            (&["1.2.3.4/33"], "Invalid VLSM: /33"),
            (&["1.2.3.4/4294967328"], "Invalid VLSM: /4294967328"),
            (&["1.2.3.4/-1"], "Invalid VLSM: /-1"),
            (&["1.2.3.4/+8"], "Invalid VLSM: /+8"),
            (&["1.2.3.4/8x"], "Invalid VLSM: /8x"),
            (&["1.2.3.4/ 8"], "Invalid VLSM: / 8"),
            (&["1.2.3.4/8/9"], "Invalid VLSM: /8/9"),
            (&["1.2.3.400/8"], "Invalid IP address: 1.2.3.400"),
            (&["1.2.3/8"], "Invalid IP address: 1.2.3"),
            (&["1.2.3.4.5/16"], "Invalid IP address: 1.2.3.4.5"),
            (&["/8"], "Missing IP address"),
            (&["", "255.0.0.0"], "Missing IP address"),
            (&["1.2.3.4", "255.0.255.0"], "Invalid net mask: 255.0.255.0"),
            (&["1.2.3.4", "0.0.0.255"], "Invalid net mask: 0.0.0.255"),
            (&["1.2.3.4", "255.255.255"], "Invalid net mask: 255.255.255"),
            (&["1.2.3.4", "255.255.255.0.0"], "Invalid net mask: 255.255.255.0.0"),
            (&["1.2.3.4", "garbage"], "Invalid net mask: garbage"),
            (&["1.2.3.4", "24"], "Invalid net mask: 24"),
            (&["1.2.3.4", ""], "Missing net mask"),
            (&["1.2.3", "255.0.0.0"], "Invalid IP address: 1.2.3"),
        ] {
            assert_eq!(err(ipcalc(&s(a))), msg, "{:?}", a);
        }
    }

    #[test]
    fn ranges() {
        assert_eq!(iprange(&s(&["192.168.1.4-192.168.1.9"])).unwrap(), s(&["192.168.1.4/30", "192.168.1.8/31"]));
        assert_eq!(iprange(&s(&["10.0.0.0", "-", "10.0.0.255"])).unwrap(), s(&["10.0.0.0/24"]));
        assert_eq!(iprange(&s(&["0.0.0.0-255.255.255.255"])).unwrap(), s(&["0.0.0.0/0"]));
        assert_eq!(iprange(&s(&["10.0.0.5-10.0.0.5"])).unwrap(), s(&["10.0.0.5"]));
        assert_eq!(iprange(&s(&["0.0.0.0-0.0.0.0"])).unwrap(), s(&["0.0.0.0"]));
        assert_eq!(iprange(&s(&["255.255.255.255-255.255.255.255"])).unwrap(), s(&["255.255.255.255"]));
        assert_eq!(iprange(&s(&["255.255.255.254-255.255.255.255"])).unwrap(), s(&["255.255.255.254/31"]));
        assert_eq!(iprange(&s(&["128.0.0.0-255.255.255.255"])).unwrap(), s(&["128.0.0.0/1"]));
        assert_eq!(iprange(&s(&["0.0.0.1-255.255.255.255"])).unwrap().len(), 32);
        assert_eq!(iprange(&s(&["0.0.0.0-255.255.255.254"])).unwrap().len(), 32);
    }

    #[test]
    fn range_errors() {
        for (a, msg) in [
            (&[][..], "Missing argument"),
            (&["10.0.0.6-10.0.0.5"], "Invalid IP address range: 10.0.0.6-10.0.0.5"),
            (&["255.255.255.255-0.0.0.0"], "Invalid IP address range: 255.255.255.255-0.0.0.0"),
            (&["10.0.0.6"], "Invalid IP address range: 10.0.0.6"),
            (&[""], "Invalid IP address range: "),
            (&["10.0.0.6-10.0.0.300"], "Invalid IP address: 10.0.0.300"),
            (&["1.2.3.4.5-1.2.3.4.9"], "Invalid IP address: 1.2.3.4.5"),
            (&["1.2.3-1.2.4"], "Invalid IP address: 1.2.3"),
            (&["1.2.3.4-1.2.3.5-1.2.3.6"], "Invalid IP address: 1.2.3.5-1.2.3.6"),
            (&["-1.2.3.4"], "Missing IP address"),
            (&["1.2.3.4-"], "Missing IP address"),
            (&["-"], "Missing IP address"),
            (&["1.2.3.4-1.2.3.5x"], "Invalid IP address: 1.2.3.5x"),
            (&["x1.2.3.4-1.2.3.5"], "Invalid IP address: x1.2.3.4"),
        ] {
            assert_eq!(err(iprange(&s(a))), msg, "{:?}", a);
        }
    }

    #[test]
    fn decimal() {
        for (a, want) in [
            ("192.168.1.1", "3232235777"),
            ("0.0.0.0", "0"),
            ("255.255.255.255", "4294967295"),
            ("3232235777", "192.168.1.1"),
            ("0", "0.0.0.0"),
            ("4294967295", "255.255.255.255"),
            ("0x10", "0.0.0.16"),
            ("0XfF", "0.0.0.255"),
            ("0xffffffff", "255.255.255.255"),
            ("010", "0.0.0.8"),
            ("037777777777", "255.255.255.255"),
            ("00", "0.0.0.0"),
            ("0004", "0.0.0.4"),
        ] {
            assert_eq!(ipdecimal(&s(&[a])).unwrap(), vec![format!("   {}", want)], "{}", a);
        }
    }

    #[test]
    fn decimal_errors() {
        let range = |a: &str| format!("Integer out of range (0 to 4294967295): {}", a);
        for (a, msg) in [
            (&[][..], "Missing argument".to_string()),
            (&["1", "2"], "Too many arguments: 2".to_string()),
            (&["1.2.3.999"], "Invalid IP address: 1.2.3.999".to_string()),
            (&["1.2.3.4.5"], "Invalid IP address: 1.2.3.4.5".to_string()),
            (&["1.2.3"], "Invalid IP address: 1.2.3".to_string()),
            (&["1.2.3.4."], "Invalid IP address: 1.2.3.4.".to_string()),
            (&["1."], "Invalid IP address: 1.".to_string()),
            (&["4294967296"], range("4294967296")),
            (&["99999999999999999999999"], range("99999999999999999999999")),
            (&["0x100000000"], range("0x100000000")),
            (&["040000000000"], range("040000000000")),
            (&["-1"], range("-1")),
            (&["-4294967297"], range("-4294967297")),
            (&["-0x10"], range("-0x10")),
            (&["-0"], "Invalid integer: -0".to_string()),
            (&["+42"], "Invalid integer: +42".to_string()),
            (&["--1"], "Invalid integer: --1".to_string()),
            (&["abc"], "Invalid integer: abc".to_string()),
            (&["08"], "Invalid integer: 08".to_string()),
            (&["1\n"], "Invalid integer: 1\\n".to_string()),
            (&["1.2.3.4\n"], "Invalid IP address: 1.2.3.4\\n".to_string()),
            (&["0x"], "Invalid integer: 0x".to_string()),
            (&["0xg"], "Invalid integer: 0xg".to_string()),
            (&["12a"], "Invalid integer: 12a".to_string()),
            (&[" 1"], "Invalid integer:  1".to_string()),
            (&["1 "], "Invalid integer: 1 ".to_string()),
            (&[""], "Invalid integer: ".to_string()),
            (&["-"], "Invalid integer: -".to_string()),
            (&["١"], "Invalid integer: ١".to_string()),
        ] {
            assert_eq!(err(ipdecimal(&s(a))), msg, "{:?}", a);
        }
    }
}
