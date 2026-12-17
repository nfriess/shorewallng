// SPDX-License-Identifier: GPL-2.0-or-later
//! The arguments of one line of iptables-restore input (or iptables-save
//! output), split as iptables does (xshared.c `add_param_to_argv`): words are
//! separated by blanks; inside double quotes a backslash takes the next
//! character as it is, and the closing quote ends the argument.

pub fn restore_args(line: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    let mut escaped = false;
    for c in line.chars() {
        if quoted {
            if escaped {
                cur.push(c);
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                quoted = false;
                args.push(std::mem::take(&mut cur));
            } else {
                cur.push(c);
            }
            continue;
        }
        match c {
            '"' => quoted = true,
            ' ' | '\t' | '\n' => {
                if !cur.is_empty() {
                    args.push(std::mem::take(&mut cur));
                }
            }
            _ => cur.push(c),
        }
    }
    if !cur.is_empty() {
        args.push(cur);
    }
    args
}

/// The value after each `--<option>` in `line`.
pub fn option_values(line: &str, option: &str) -> Vec<String> {
    let args = restore_args(line);
    args.windows(2).filter(|w| w[0] == option).map(|w| w[1].clone()).collect()
}
