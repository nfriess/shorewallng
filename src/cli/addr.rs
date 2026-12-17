// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! `ipcalc`, `iprange` and `ipdecimal` (Perl/shell: lib.cli ipcalc_command,
//! iprange_command, ipdecimal_command, with the helpers from lib.core and
//! lib.common).
//!
//! The shell does its arithmetic in the shell's integer type (64 bits in dash
//! and busybox ash on 64-bit systems); the same wrapping 64-bit arithmetic is
//! used here, so the results agree with the shell CLI, including its quirks
//! (an address with more than four octets is accepted by `ipdecimal`, and an
//! integer outside 0..2^32 wraps in `ipdecimal`).
//!
//! Deliberate differences, all for input the shell handles by accident:
//! octets and VLSMs are always decimal (the shell's arithmetic reads `08` as a
//! bad octal number and `010` as 8), and an `ipdecimal` argument that is not a
//! number is an error (the shell evaluates it as a shell variable name).

use super::CliError;

/// Perl/shell: lib.core valid_address. Each `.`-separated field (as the shell
/// splits with IFS=.) must be 1-3 digits (`[0-9]|[0-9][0-9]|[1-2][0-9][0-9]`)
/// and less than 256. The number of fields is not checked.
pub fn valid_address(a: &str) -> bool {
    for x in ifs_split(a) {
        let b = x.as_bytes();
        let shape = match b.len() {
            1 | 2 => b.iter().all(u8::is_ascii_digit),
            3 => matches!(b[0], b'1' | b'2') && b[1].is_ascii_digit() && b[2].is_ascii_digit(),
            _ => false,
        };
        if !shape || x.parse::<u32>().map(|n| n >= 256).unwrap_or(true) {
            return false;
        }
    }
    true
}

/// Field splitting of `$1` with IFS=. : empty fields are kept except a trailing one.
fn ifs_split(s: &str) -> Vec<&str> {
    if s.is_empty() {
        return Vec::new();
    }
    let mut v: Vec<&str> = s.split('.').collect();
    if s.ends_with('.') {
        v.pop();
    }
    v
}

/// Perl/shell: lib.common decodeaddr (fields already validated).
pub fn decodeaddr(a: &str) -> i64 {
    ifs_split(a).iter().fold(0i64, |t, x| t.wrapping_shl(8) | x.parse::<i64>().unwrap_or(0))
}

/// Perl/shell: lib.common encodeaddr (the low 32 bits, arithmetic shifts).
pub fn encodeaddr(addr: i64) -> String {
    let mut a = addr;
    let mut y = (a & 255).to_string();
    for _ in 0..3 {
        a >>= 8;
        y = format!("{}.{}", a & 255, y);
    }
    y
}

/// Perl/shell: lib.core ip_vlsm. `None` for a non-contiguous mask (the shell
/// prints "Invalid net mask" and returns no VLSM).
pub fn ip_vlsm(mask: &str) -> Option<i64> {
    let mut m = decodeaddr(mask);
    let x: i64 = 128 << 24;
    let mut vlsm = 0;
    while x & m != 0 {
        m = if m == x { 0 } else { m.wrapping_shl(1) };
        vlsm += 1;
    }
    if m & 0x7fff_ffff != 0 {
        None
    } else {
        Some(vlsm)
    }
}

fn ip_netmask(vlsm: i64) -> i64 {
    if vlsm == 0 {
        0
    } else {
        (-1i64).wrapping_shl((32 - vlsm) as u32)
    }
}

fn ip_broadcast(vlsm: i64) -> i64 {
    let x = 32 - vlsm;
    if x == 32 {
        -1
    } else {
        1i64.wrapping_shl(x as u32) - 1
    }
}

/// Perl/shell: lib.core ip_range (the IPv4 form `a.b.c.d-e.f.g.h`): the
/// smallest list of networks and hosts that covers the range.
pub fn ip_range(range: &str) -> Result<Vec<String>, CliError> {
    let (a, b) = match (range.rfind('-'), range.find('-')) {
        (Some(l), Some(f)) => (&range[..l], &range[f + 1..]),
        _ => return Ok(vec![range.to_string()]),
    };
    let mut first = decodeaddr(a);
    let last = decodeaddr(b);
    if first > last {
        return Err(CliError::usage(format!("Invalid IP address range: {}", range)));
    }
    let l = last + 1;
    let mut out = Vec::new();
    while l > first {
        let mut vlsm = String::new();
        let (mut x, mut y, mut z) = (31i64, 2i64, 1i64);
        while first % y == 0 && first + y <= l {
            vlsm = format!("/{}", x);
            x -= 1;
            z = y;
            y = y.wrapping_mul(2);
        }
        out.push(format!("{}{}", encodeaddr(first), vlsm));
        first += z;
    }
    Ok(out)
}

fn missing_argument() -> CliError {
    CliError::usage("Missing argument")
}

fn too_many(arg: &str) -> CliError {
    CliError::usage(format!("Too many arguments: {}", arg))
}

/// `ipcalc { <address>/<vlsm> | <address> <netmask> }`; `args` excludes the command.
// Perl/shell: lib.cli ipcalc_command
pub fn ipcalc(args: &[String]) -> Result<Vec<String>, CliError> {
    let (address, vlsm): (String, Option<String>) = match args.len() {
        1 => {
            // address=${2%/*}  vlsm=${2#*/}
            let a = &args[0];
            let addr = a.rsplit_once('/').map(|(x, _)| x).unwrap_or(a).to_string();
            let vlsm = a.split_once('/').map(|(_, v)| v).unwrap_or(a).to_string();
            (addr, Some(vlsm))
        }
        2 => (args[0].clone(), ip_vlsm(&args[1]).map(|v| v.to_string())),
        0 => return Err(missing_argument()),
        _ => return Err(too_many(&args[2])),
    };
    if !valid_address(&address) {
        return Err(CliError::usage(format!("Invalid IP address: {}", address)));
    }
    let vlsm = match vlsm {
        Some(v) if !v.is_empty() => v,
        Some(_) => return Err(CliError::usage("Missing VLSM")),
        None => {
            // the shell's ip_vlsm prints this before ipcalc gives up
            return Err(CliError::usage(format!("Invalid net mask: {}", args[1])));
        }
    };
    if address == vlsm {
        return Err(CliError::usage("Invalid VLSM"));
    }
    let n: i64 = match vlsm.parse::<i64>() {
        Ok(n) if vlsm.bytes().all(|c| c.is_ascii_digit()) && n <= 32 => n,
        Ok(n) if vlsm.bytes().all(|c| c.is_ascii_digit()) && n > 32 => return Err(CliError::usage(format!("Invalid VLSM: /{}", vlsm))),
        _ => return Err(CliError::usage(format!("Invalid VLSM: {}", vlsm))),
    };
    let decoded = decodeaddr(&address);
    let netmask = ip_netmask(n);
    let network = decoded & netmask;
    Ok(vec![
        format!("   CIDR={}/{}", address, vlsm),
        format!("   NETMASK={}", encodeaddr(netmask)),
        format!("   NETWORK={}", encodeaddr(network)),
        format!("   BROADCAST={}", encodeaddr(network | ip_broadcast(n))),
    ])
}

/// `iprange <address>-<address>`; the arguments are joined first, so
/// `iprange 10.0.0.1 - 10.0.0.9` works too.
// Perl/shell: lib.cli iprange_command
pub fn iprange(args: &[String]) -> Result<Vec<String>, CliError> {
    let range: String = args.concat();
    // case $range in *.*.*.*-*.*.*.*)
    let shape = range.match_indices('-').any(|(i, _)| range[..i].matches('.').count() >= 3 && range[i + 1..].matches('.').count() >= 3);
    if !shape {
        return Err(CliError::usage(format!("Invalid ip range: {}", range)));
    }
    let (Some(l), Some(f)) = (range.rfind('-'), range.find('-')) else { unreachable!() };
    for a in [&range[..l], &range[f + 1..]] {
        if !valid_address(a) {
            return Err(CliError::usage(format!("Invalid IP address: {}", a)));
        }
    }
    // ip_range's own pattern: [0-9]*.*.*.*-*.*.*.*
    if !range.as_bytes()[0].is_ascii_digit() {
        return Ok(vec![range]);
    }
    ip_range(&range)
}

/// `ipdecimal { <address> | <integer> }`.
// Perl/shell: lib.cli ipdecimal_command
pub fn ipdecimal(args: &[String]) -> Result<Vec<String>, CliError> {
    match args.len() {
        0 => return Err(missing_argument()),
        1 => {}
        _ => return Err(too_many(&args[1])),
    }
    let a = &args[0];
    if a.matches('.').count() >= 3 {
        if !valid_address(a) {
            return Err(CliError::usage(format!("Invalid IP address: {}", a)));
        }
        Ok(vec![format!("   {}", decodeaddr(a))])
    } else {
        let n = shell_integer(a).ok_or_else(|| CliError::usage(format!("Invalid integer: {}", a)))?;
        Ok(vec![format!("   {}", encodeaddr(n))])
    }
}

/// An integer constant as shell arithmetic reads it: optional sign, then
/// decimal, `0x` hex or leading-zero octal; wraps to 64 bits.
fn shell_integer(s: &str) -> Option<i64> {
    let (neg, body) = match s.as_bytes().first()? {
        b'-' => (true, &s[1..]),
        b'+' => (false, &s[1..]),
        _ => (false, s),
    };
    let (radix, digits) = if let Some(h) = body.strip_prefix("0x").or_else(|| body.strip_prefix("0X")) {
        (16, h)
    } else if body.len() > 1 && body.starts_with('0') {
        (8, &body[1..])
    } else {
        (10, body)
    };
    if digits.is_empty() {
        return None;
    }
    let mut v: i64 = 0;
    for c in digits.chars() {
        let d = c.to_digit(radix)? as i64;
        v = v.wrapping_mul(radix as i64).wrapping_add(d);
    }
    Some(if neg { v.wrapping_neg() } else { v })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn address_validation_follows_valid_address() {
        assert!(valid_address("192.168.1.1"));
        assert!(valid_address("0.0.0.0"));
        assert!(valid_address("1.2.3.4.5"));
        assert!(valid_address("1.2.3.4."));
        assert!(!valid_address("1..2.3"));
        assert!(!valid_address("256.1.1.1"));
        assert!(!valid_address("010.1.1.1"));
        assert!(!valid_address("1.2.3.x"));
        assert!(valid_address("01.2.3.4"));
    }

    #[test]
    fn encode_decode() {
        assert_eq!(decodeaddr("192.168.1.1"), 3232235777);
        assert_eq!(encodeaddr(3232235777), "192.168.1.1");
        assert_eq!(encodeaddr(-1), "255.255.255.255");
        assert_eq!(encodeaddr(4294967296), "0.0.0.0");
        assert_eq!(decodeaddr("1.2.3.4.5"), 0x0102030405);
    }

    #[test]
    fn vlsm_from_mask() {
        assert_eq!(ip_vlsm("255.255.255.0"), Some(24));
        assert_eq!(ip_vlsm("255.255.255.255"), Some(32));
        assert_eq!(ip_vlsm("0.0.0.0"), Some(0));
        assert_eq!(ip_vlsm("128.0.0.0"), Some(1));
        assert_eq!(ip_vlsm("255.0.255.0"), None);
    }

    #[test]
    fn ipcalc_forms() {
        let want = s(&["   CIDR=192.168.1.77/24", "   NETMASK=255.255.255.0", "   NETWORK=192.168.1.0", "   BROADCAST=192.168.1.255"]);
        assert_eq!(ipcalc(&s(&["192.168.1.77/24"])).unwrap(), want);
        assert_eq!(ipcalc(&s(&["192.168.1.77", "255.255.255.0"])).unwrap(), want);
        let z = ipcalc(&s(&["10.1.2.3/0"])).unwrap();
        assert_eq!(z[2], "   NETWORK=0.0.0.0");
        assert_eq!(z[3], "   BROADCAST=255.255.255.255");
        let h = ipcalc(&s(&["10.1.2.3/32"])).unwrap();
        assert_eq!(h[3], "   BROADCAST=10.1.2.3");
    }

    #[test]
    fn ipcalc_errors() {
        for (a, msg) in [
            (s(&[]), "Missing argument"),
            (s(&["1.2.3.4", "255.0.0.0", "x"]), "Too many arguments: x"),
            (s(&["1.2.3.4"]), "Invalid VLSM"),
            (s(&["1.2.3.4/"]), "Missing VLSM"),
            (s(&["1.2.3.4/33"]), "Invalid VLSM: /33"),
            (s(&["1.2.3.400/8"]), "Invalid IP address: 1.2.3.400"),
            (s(&["1.2.3.4", "255.0.255.0"]), "Invalid net mask"),
        ] {
            let e = ipcalc(&a).unwrap_err();
            assert_eq!(e.status(), 2);
            assert!(e.msg.contains(msg), "{:?}: {}", a, e.msg);
        }
    }

    #[test]
    fn ranges() {
        assert_eq!(iprange(&s(&["192.168.1.4-192.168.1.9"])).unwrap(), s(&["192.168.1.4/30", "192.168.1.8/31"]));
        assert_eq!(iprange(&s(&["10.0.0.0", "-", "10.0.0.255"])).unwrap(), s(&["10.0.0.0/24"]));
        assert_eq!(iprange(&s(&["0.0.0.0-255.255.255.255"])).unwrap(), s(&["0.0.0.0/0"]));
        assert_eq!(iprange(&s(&["10.0.0.5-10.0.0.5"])).unwrap(), s(&["10.0.0.5"]));
        assert!(iprange(&s(&["10.0.0.6-10.0.0.5"])).unwrap_err().msg.contains("Invalid IP address range"));
        assert!(iprange(&s(&["10.0.0.6"])).unwrap_err().msg.contains("Invalid ip range"));
        assert!(iprange(&s(&[])).is_err());
        assert!(iprange(&s(&["10.0.0.6-10.0.0.300"])).unwrap_err().msg.contains("Invalid IP address: 10.0.0.300"));
    }

    #[test]
    fn decimal() {
        assert_eq!(ipdecimal(&s(&["192.168.1.1"])).unwrap(), s(&["   3232235777"]));
        assert_eq!(ipdecimal(&s(&["3232235777"])).unwrap(), s(&["   192.168.1.1"]));
        assert_eq!(ipdecimal(&s(&["-1"])).unwrap(), s(&["   255.255.255.255"]));
        assert_eq!(ipdecimal(&s(&["0x10"])).unwrap(), s(&["   0.0.0.16"]));
        assert_eq!(ipdecimal(&s(&["010"])).unwrap(), s(&["   0.0.0.8"]));
        assert!(ipdecimal(&s(&["abc"])).is_err());
        assert!(ipdecimal(&s(&[])).unwrap_err().msg.contains("Missing argument"));
        assert!(ipdecimal(&s(&["1", "2"])).unwrap_err().msg.contains("Too many arguments: 2"));
        assert!(ipdecimal(&s(&["1.2.3.999"])).unwrap_err().msg.contains("Invalid IP address"));
    }
}
