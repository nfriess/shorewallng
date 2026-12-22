// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! Script comparison: split a generated script into shell functions and
//! compare the runtime commands after normalizing whitespace, comments, progress
//! messages and the fixed Perl-to-shorewallng substitutions. The rulesets inside
//! `setup_netfilter` and `stop_firewall` are compared separately by `canon`.

#![allow(dead_code)]

use std::collections::BTreeMap;

/// Where the two scripts differ in environment.
pub struct Env<'a> {
    /// Directory the Perl reference was generated with (`/PERLREF/cfg-<case>/`).
    pub perl_cfg: String,
    /// Configuration directory used for the Rust run (with trailing slash).
    pub rust_cfg: String,
    /// Parent of the `shorewallng` share directory used for the Rust run.
    pub rust_share_parent: &'a str,
}

/// Fixed substitutions applied to the Perl reference (Perl product names to ours).
/// Only text that is not a comment survives to the comparison, so these cover
/// commands, messages and the usage text edited per share/runtime/CHANGES.
const PERL_TO_NG: &[(&str, &str)] = &[
    ("/PERLREF/etc/shorewall6", "/etc/shorewallng6"),
    ("/PERLREF/etc/shorewall", "/etc/shorewallng"),
    ("/PERLREF/var/shorewall6", "/var/lib/shorewallng6"),
    ("/PERLREF/var/shorewall", "/var/lib/shorewallng"),
    ("/PERLREF/var", "/var/lib"),
    ("/PERLREF/etc", "/etc"),
    ("/PERLREF/share", "/usr/share"),
    ("/usr/share/shorewall6", "/usr/share/shorewallng"),
    ("/usr/share/shorewall", "/usr/share/shorewallng"),
    ("g_product=Shorewall6", "g_product=Shorewallng6"),
    ("g_product=Shorewall", "g_product=Shorewallng"),
    ("g_program=shorewall6", "g_program=shorewallng6"),
    ("g_program=shorewall", "g_program=shorewallng"),
    ("shorewall6.conf", "shorewallng6.conf"),
    ("shorewall.conf", "shorewallng.conf"),
    ("Standard Shorewall verbosity", "Standard Shorewallng verbosity"),
];

/// One function (or the top level) of a script: normalized command lines.
pub type Functions = Vec<(String, Vec<String>)>;

fn replace_all_guarded(s: &str, from: &str, to: &str) -> String {
    // do not touch text that already carries the new name
    let mut out = String::new();
    let mut rest = s;
    while let Some(p) = rest.find(from) {
        out.push_str(&rest[..p]);
        let after = &rest[p + from.len()..];
        if after.starts_with("ng") {
            out.push_str(from);
        } else {
            out.push_str(to);
        }
        rest = after;
    }
    out.push_str(rest);
    out
}

/// True for the first line of a shell function definition at column 0.
fn function_name(line: &str) -> Option<&str> {
    let name_end = line.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))?;
    if name_end == 0 || line.as_bytes()[0].is_ascii_digit() {
        return None;
    }
    let rest = &line[name_end..];
    let name = &line[..name_end];
    if rest.starts_with("()") && !matches!(name, "if" | "then" | "while" | "case") {
        Some(name)
    } else {
        None
    }
}

fn normalize_ws(l: &str) -> String {
    l.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Split a script into functions with normalized lines. `side_perl` applies the
/// Perl-to-ng substitutions and the Perl config directory.
pub fn normalize(text: &str, cfg: &str, share_parent: Option<&str>, perl: bool) -> Functions {
    let mut out: Functions = vec![("<main>".into(), Vec::new())];
    let mut in_ruleset_doc = false;
    let mut in_loop = false;
    for raw in text.lines() {
        let mut line = raw.to_string();
        if perl {
            for (from, to) in PERL_TO_NG {
                line = replace_all_guarded(&line, from, to);
            }
        }
        if let Some(sp) = share_parent {
            line = line.replace(&format!("{}/shorewallng", sp), "/usr/share/shorewallng").replace(sp, "/usr/share");
        }
        line = line.replace(cfg, "<CFG>/");
        // here-documents of iptables-restore input
        if in_ruleset_doc {
            if raw.trim() == "__EOF__" {
                in_ruleset_doc = false;
            }
            continue;
        }
        if in_loop {
            if raw.trim() == "done" {
                in_loop = false;
            }
            continue;
        }
        let t = raw.trim();
        if t == "cat >&3 << __EOF__" || t == "cat << __EOF__ >&3" {
            in_ruleset_doc = true;
            push_marker(&mut out);
            continue;
        }
        if t.starts_with("for address in $ALL_BCASTS; do") || t.starts_with("for address in $ALL_ACASTS; do") || (t.starts_with("for ") && t.contains("; do") && t.contains("ALL_")) {
            // loops that generate rules at run time are part of the ruleset
            if t.contains("ALL_BCASTS") || t.contains("ALL_ACASTS") {
                in_loop = true;
                push_marker(&mut out);
                continue;
            }
        }
        if t.starts_with("[ -f ${VARDIR}/.dynamic ] && cat ${VARDIR}/.dynamic >&3") || (t.starts_with("[ -s /${VARDIR}/.") && t.ends_with(">&3")) {
            push_marker(&mut out);
            continue;
        }
        // comments and blank lines
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if let Some(name) = function_name(&line) {
            out.push((name.to_string(), Vec::new()));
        }
        let mut norm = normalize_ws(&line);
        if norm.starts_with("CONFIG_PATH=") {
            norm = "CONFIG_PATH=<path>".into();
        }
        if norm.starts_with("g_basedir=") {
            norm = "g_basedir=<dir>".into();
        }
        for lvl in ["progress_message3", "progress_message2", "progress_message"] {
            if norm.starts_with(lvl) && norm[lvl.len()..].starts_with(' ') {
                norm = format!("{} <msg>", lvl);
                break;
            }
        }
        out.last_mut().unwrap().1.push(norm);
    }
    out
}

fn push_marker(out: &mut Functions) {
    let v = &mut out.last_mut().unwrap().1;
    if v.last().map(String::as_str) != Some("<RULESET>") {
        v.push("<RULESET>".into());
    }
}

/// Compare the two scripts. Returns a report of the first difference per function.
pub fn compare(perl: &str, rust: &str, env: &Env) -> Option<String> {
    compare_accepting(perl, rust, env, &[])
}

/// An accepted command difference: a normalized Perl command line and the
/// normalized Rust line that replaces it (case.toml `accepted_command`).
/// Either side may hold several consecutive lines joined by
/// [`ACCEPTED_NEXT_LINE`], the same number on both sides: the run of lines
/// is replaced, so a line that also occurs elsewhere is replaced only after
/// the given line.
pub type AcceptedCommand = (String, String);

/// What joins the consecutive lines of one side of an [`AcceptedCommand`].
pub const ACCEPTED_NEXT_LINE: &str = " <NL> ";

/// One accepted command difference that applies to every generated script of
/// a family (`family` 4 or 6) or of both (`family` 0).
pub struct GlobalAccepted {
    pub family: u8,
    pub perl: &'static str,
    pub rust: &'static str,
}

/// Accepted command differences that apply to every generated script, made on
/// purpose and predated by every Perl reference: changes to the shared runtime
/// (share/runtime/CHANGES) and to the script's own commands. They are applied
/// like case.toml `accepted_command` entries; `global_accepted_unused` reports
/// an entry that a full Perl script of its family does not contain, so the
/// harness can insist that each one is still needed.
pub const GLOBAL_ACCEPTED_COMMANDS: &[GlobalAccepted] = &[
    // S10: MODULESDIR also searches /lib/modules/$uname (lib.common, twice).
    GlobalAccepted {
        family: 0,
        perl: "MODULESDIR=/lib/modules/$uname/kernel/net/ipv${g_family}/netfilter:/lib/modules/$uname/kernel/net/netfilter:/lib/modules/$uname/kernel/net/sched:/lib/modules/$uname/extra:/lib/modules/$uname/extra/ipset",
        rust: "MODULESDIR=/lib/modules/$uname:/lib/modules/$uname/kernel/net/ipv${g_family}/netfilter:/lib/modules/$uname/kernel/net/netfilter:/lib/modules/$uname/kernel/net/sched:/lib/modules/$uname/extra:/lib/modules/$uname/extra/ipset",
    },
    // The state files are written by quoted here-documents: their text is
    // written as it is, never expanded.
    GlobalAccepted { family: 4, perl: "cat > ${VARDIR}/proxyarp << __EOF__", rust: "cat > ${VARDIR}/proxyarp << '__EOF__'" },
    GlobalAccepted { family: 6, perl: "cat > ${VARDIR}/proxyndp << __EOF__", rust: "cat > ${VARDIR}/proxyndp << '__EOF__'" },
    GlobalAccepted { family: 0, perl: "cat > ${VARDIR}/zones << __EOF__", rust: "cat > ${VARDIR}/zones << '__EOF__'" },
    GlobalAccepted { family: 0, perl: "cat > ${VARDIR}/policies << __EOF__", rust: "cat > ${VARDIR}/policies << '__EOF__'" },
    GlobalAccepted { family: 0, perl: "cat > ${VARDIR}/marks << __EOF__", rust: "cat > ${VARDIR}/marks << '__EOF__'" },
    // prog.footer: SUBSYSLOCK is created by touch_subsyslock (an added
    // function), never through a symbolic link.
    GlobalAccepted { family: 0, perl: r#"[ -n "$SUBSYSLOCK" ] && touch $SUBSYSLOCK"#, rust: r#"[ -n "$SUBSYSLOCK" ] && touch_subsyslock"# },
    GlobalAccepted { family: 0, perl: "[ $status -eq 0 ] && touch $SUBSYSLOCK || rm -f $SUBSYSLOCK", rust: "[ $status -eq 0 ] && touch_subsyslock || rm -f $SUBSYSLOCK" },
];

/// An accepted difference of several lines in one runtime function of every
/// generated script: the run of command lines `perl` (contiguous after
/// normalization) is replaced by the run `rust`, which may be longer or
/// shorter. For changes that do not map line to line.
pub struct GlobalAcceptedBlock {
    /// 4 or 6 for the scripts of one family, 0 for both.
    pub family: u8,
    pub function: &'static str,
    pub perl: &'static [&'static str],
    pub rust: &'static [&'static str],
}

/// Accepted block differences of the generated scripts of some
/// configurations only, so a script without the Perl run is no error (unlike
/// `GLOBAL_ACCEPTED_BLOCKS`).
pub const GLOBAL_CONDITIONAL_BLOCKS: &[GlobalAcceptedBlock] = &[
    // stop_firewall (generated, not the runtime library): with
    // IP_FORWARDING=On, stop (and clear, which stops first) turns
    // forwarding off; Shorewall 5.2.9 turned it on (IP_FORWARDING=Keep
    // writes neither). Progress messages compare as `<msg>`.
    GlobalAcceptedBlock {
        family: 4,
        function: "stop_firewall",
        perl: &["echo 1 > /proc/sys/net/ipv4/ip_forward", "progress_message2 <msg>"],
        rust: &["echo 0 > /proc/sys/net/ipv4/ip_forward", "progress_message2 <msg>"],
    },
    GlobalAcceptedBlock {
        family: 6,
        function: "stop_firewall",
        perl: &["echo 1 > /proc/sys/net/ipv6/conf/all/forwarding", "progress_message2 <msg>"],
        rust: &["echo 0 > /proc/sys/net/ipv6/conf/all/forwarding", "progress_message2 <msg>"],
    },
];

/// Accepted block differences of every generated script (both families),
/// changes to the shared runtime recorded in share/runtime/CHANGES.
pub const GLOBAL_ACCEPTED_BLOCKS: &[GlobalAcceptedBlock] = &[
    // lib.common mutex_on: MUTEX_TIMEOUT running out fails without touching
    // the firewall (it gave up and went on without the lock, or called
    // fatal_error); busybox `lock -n` is polled until MUTEX_TIMEOUT.
    GlobalAcceptedBlock {
        family: 0,
        function: "mutex_on",
        perl: &[
            r#"if [ -n "$openwrt" ]; then"#,
            r#"lock ${lockf} || fatal_error "Can't lock ${lockf}""#,
            r#"g_havemutex="lock -u ${lockf}""#,
            r#"elif qt mywhich lockfile; then"#,
            r#"lockfile -${MUTEX_TIMEOUT} -r1 ${lockf} || fatal_error "Can't lock ${lockf}""#,
            r#"g_havemutex="rm -f ${lockf}""#,
            r#"chmod u+w ${lockf}"#,
            r#"echo $$ > ${lockf}"#,
            r#"chmod u-w ${lockf}"#,
            r#"else"#,
            r#"while [ -f ${lockf} -a ${try} -lt ${MUTEX_TIMEOUT} ] ; do"#,
            r#"sleep 1"#,
            r#"try=$((${try} + 1))"#,
            r#"done"#,
            r#"if [ ${try} -lt ${MUTEX_TIMEOUT} ] ; then"#,
            r#"echo $$ > ${lockf}"#,
            r#"g_havemutex="rm -f ${lockf}""#,
            r#"else"#,
            r#"echo "Giving up on lock file ${lockf}" >&2"#,
            r#"fi"#,
            r#"fi"#,
            r#"if [ -n "$g_havemutex" ]; then"#,
            r#"trap mutex_off EXIT"#,
            r#"fi"#,
        ],
        rust: &[
            r#"if [ -n "$openwrt" ]; then"#,
            r#"while :; do"#,
            r#"if lock -n ${lockf} 2> /dev/null; then"#,
            r#"g_havemutex="lock -u ${lockf}""#,
            r#"break"#,
            r#"fi"#,
            r#"[ ${try} -lt ${MUTEX_TIMEOUT} ] || break"#,
            r#"sleep 1"#,
            r#"try=$((${try} + 1))"#,
            r#"done"#,
            r#"elif qt mywhich lockfile; then"#,
            r#"if lockfile -${MUTEX_TIMEOUT} -r1 ${lockf}; then"#,
            r#"g_havemutex="rm -f ${lockf}""#,
            r#"chmod u+w ${lockf}"#,
            r#"echo $$ > ${lockf}"#,
            r#"chmod u-w ${lockf}"#,
            r#"fi"#,
            r#"else"#,
            r#"while [ ${try} -lt ${MUTEX_TIMEOUT} ] ; do"#,
            r#"if ( set -C; echo $$ > ${lockf} ) 2> /dev/null; then"#,
            r#"g_havemutex="rm -f ${lockf}""#,
            r#"break"#,
            r#"fi"#,
            r#"sleep 1"#,
            r#"try=$((${try} + 1))"#,
            r#"done"#,
            r#"fi"#,
            r#"if [ -n "$g_havemutex" ]; then"#,
            r#"trap mutex_off EXIT"#,
            r#"else"#,
            r#"echo "   ERROR: Can't lock ${lockf}" >&2"#,
            r#"mylogger daemon.err "ERROR:$g_product $COMMAND failed:Can't lock ${lockf}""#,
            r#"exit 2"#,
            r#"fi"#,
        ],
    },
    // lib.common mutex_on: the lock directory is made for root alone, and
    // a lock file that is a symbolic link is refused; without busybox
    // lock or procmail's lockfile, the lock file is created exclusively
    // (noclobber), never through a symbolic link.
    GlobalAcceptedBlock {
        family: 0,
        function: "mutex_on",
        perl: &[r#"[ -d "$lockd" ] || mkdir -p "$lockd""#],
        rust: &[
            r#"[ -d "$lockd" ] || ( umask 077; mkdir -p "$lockd" )"#,
            r#"if [ -h "$lockf" ]; then"#,
            r#"echo "   ERROR: Can't lock ${lockf}: it is a symbolic link" >&2"#,
            r#"mylogger daemon.err "ERROR:$g_product $COMMAND failed:Can't lock ${lockf}: it is a symbolic link""#,
            r#"exit 2"#,
            r#"fi"#,
        ],
    },
    // No start-up log: the script neither sets STARTUP_LOG and
    // LOG_VERBOSITY nor writes to the file; the init system keeps the
    // output. startup_error and fatal_error send their message to the
    // system log when the CLI asks for it (SW_SYSLOG_ERRORS).
    GlobalAcceptedBlock { family: 0, function: "initialize", perl: &[r#"LOG_VERBOSITY="2""#], rust: &[] },
    GlobalAcceptedBlock { family: 4, function: "initialize", perl: &[r#"STARTUP_LOG="/var/log/shorewall-init.log""#], rust: &[] },
    GlobalAcceptedBlock { family: 6, function: "initialize", perl: &[r#"STARTUP_LOG="/var/log/shorewall6-init.log""#], rust: &[] },
    GlobalAcceptedBlock { family: 0, function: "progress_message", perl: STARTUP_LOG_WRITE[0], rust: &[] },
    GlobalAcceptedBlock { family: 0, function: "progress_message2", perl: STARTUP_LOG_WRITE[1], rust: &[] },
    GlobalAcceptedBlock { family: 0, function: "progress_message3", perl: STARTUP_LOG_WRITE[2], rust: &[] },
    GlobalAcceptedBlock { family: 0, function: "fatal_error", perl: STARTUP_LOG_ERROR, rust: SYSLOG_ERROR },
    GlobalAcceptedBlock { family: 0, function: "startup_error", perl: STARTUP_LOG_ERROR, rust: SYSLOG_STARTUP_ERROR },
    GlobalAcceptedBlock {
        family: 0,
        function: "startup_error",
        perl: &[
            r#"if [ $LOG_VERBOSITY -ge 0 ]; then"#,
            r#"timestamp="$(date +'%b %e %T') ""#,
            r#"case $COMMAND in"#,
            r#"start)"#,
            r#"echo "${timestamp}  ERROR:$g_product start failed:Firewall state not changed" >> $STARTUP_LOG"#,
            r#";;"#,
            r#"restart)"#,
            r#"echo "${timestamp}  ERROR:$g_product restart failed:Firewall state not changed" >> $STARTUP_LOG"#,
            r#";;"#,
            r#"restore)"#,
            r#"echo "${timestamp}  ERROR:$g_product restore failed:Firewall state not changed" >> $STARTUP_LOG"#,
            r#";;"#,
            r#"esac"#,
            r#"fi"#,
        ],
        rust: &[],
    },
    // DISABLE_IPV6 is not an option of shorewallng: clear no longer resets
    // the ip6tables policies that disable_ipv6 set.
    GlobalAcceptedBlock {
        family: 4,
        function: "clear_firewall",
        perl: &[
            r#"if [ -n "$DISABLE_IPV6" ]; then"#,
            r#"if [ -x $IP6TABLES ]; then"#,
            r#"$IP6TABLES -P INPUT ACCEPT 2> /dev/null"#,
            r#"$IP6TABLES -P OUTPUT ACCEPT 2> /dev/null"#,
            r#"$IP6TABLES -P FORWARD ACCEPT 2> /dev/null"#,
            r#"fi"#,
            r#"fi"#,
        ],
        rust: &[],
    },
    // prog.footer, at the top level after the last function definition
    GlobalAcceptedBlock {
        family: 0,
        function: "reload_command",
        perl: &[
            r#"if [ -n "$STARTUP_LOG" ]; then"#,
            r#"touch $STARTUP_LOG"#,
            r#"chmod 0600 $STARTUP_LOG"#,
            r#"if [ ${SHOREWALL_INIT_SCRIPT:-0} -eq 1 ]; then"#,
            r#"exec 2>>$STARTUP_LOG"#,
            r#"fi"#,
            r#"fi"#,
        ],
        rust: &[],
    },
    // lib.runtime detect_dynamic_gateway and detect_gateway: each source of
    // the gateway counts only when it gives an address of the family
    // (valid_gateway, an added function), since the gateway is put into
    // the commands of the routing undo files, which are run later; dhcpcd's
    // info file is read with sed instead of being run with eval, and its
    // first gateway is taken.
    GlobalAcceptedBlock {
        family: 4,
        function: "detect_dynamic_gateway",
        perl: &[
            r#"if [ -z "$gateway" ]; then"#,
            r#"gateway=$( find_peer $($IP addr list $interface 2>/dev/null ) )"#,
            r#"fi"#,
            r#"file="${VARLIB}/dhcpcd/dhcpcd-${1}.info""#,
            r#"if [ -z "$gateway" -a -f "${file}" ]; then"#,
            r#"eval $(grep ^GATEWAYS= "${file}" 2> /dev/null)"#,
            r#"[ -n "$GATEWAYS" ] && GATEWAYS=${GATEWAYS%,*} && gateway=$GATEWAYS"#,
            r#"fi"#,
            r#"for file in \"#,
            r#""${VARLIB}/dhcp/dhclient-${1}.lease" \"#,
            r#""${VARLIB}/dhcp/dhclient.${1}.leases""#,
            r#"do"#,
            r#"[ -n "$gateway" ] && break"#,
            r#"if [ -f "${file}" ]; then"#,
            r#"gateway=$(grep 'option routers' "${file}" | tail -n 1 | while read j1 j2 gateway; do echo "${gateway%\;}" ; return 0; done)"#,
            r#"fi"#,
            r#"done"#,
            r#"if [ -z "$gateway" -a -n "$(mywhich nmcli)" ]; then"#,
            r#"if [ $g_family = 4 ]; then"#,
            r#"gateway=$(nmcli --fields DHCP4.OPTION,IP4.GATEWAY device show ${1} 2> /dev/null | sed -rn '/( routers = |IP4.GATEWAY:.*[1-9])/{s/.* //;p;q}')"#,
            r#"else"#,
            r#"gateway=$(nmcli --terse --fields IP6.GATEWAY device show ${1} 2> /dev/null | cut -f2- -d':')"#,
            r#"fi"#,
        ],
        rust: &[
            r#"valid_gateway "$gateway" || gateway="#,
            r#"if [ -z "$gateway" ]; then"#,
            r#"gateway=$( find_peer $($IP addr list $interface 2>/dev/null ) )"#,
            r#"valid_gateway "$gateway" || gateway="#,
            r#"fi"#,
            r#"file="${VARLIB}/dhcpcd/dhcpcd-${1}.info""#,
            r#"if [ -z "$gateway" -a -f "${file}" ]; then"#,
            r#"GATEWAYS=$(sed -n 's/^GATEWAYS=//p' "${file}" 2> /dev/null | tail -n 1 | tr -d "\"'")"#,
            r#"[ -n "$GATEWAYS" ] && gateway=${GATEWAYS%%,*}"#,
            r#"valid_gateway "$gateway" || gateway="#,
            r#"fi"#,
            r#"for file in \"#,
            r#""${VARLIB}/dhcp/dhclient-${1}.lease" \"#,
            r#""${VARLIB}/dhcp/dhclient.${1}.leases""#,
            r#"do"#,
            r#"[ -n "$gateway" ] && break"#,
            r#"if [ -f "${file}" ]; then"#,
            r#"gateway=$(grep 'option routers' "${file}" | tail -n 1 | while read j1 j2 gateway; do echo "${gateway%\;}" ; return 0; done)"#,
            r#"valid_gateway "$gateway" || gateway="#,
            r#"fi"#,
            r#"done"#,
            r#"if [ -z "$gateway" -a -n "$(mywhich nmcli)" ]; then"#,
            r#"if [ $g_family = 4 ]; then"#,
            r#"gateway=$(nmcli --fields DHCP4.OPTION,IP4.GATEWAY device show ${1} 2> /dev/null | sed -rn '/( routers = |IP4.GATEWAY:.*[1-9])/{s/.* //;p;q}')"#,
            r#"else"#,
            r#"gateway=$(nmcli --terse --fields IP6.GATEWAY device show ${1} 2> /dev/null | cut -f2- -d':')"#,
            r#"fi"#,
            r#"valid_gateway "$gateway" || gateway="#,
        ],
    },
    GlobalAcceptedBlock {
        family: 4,
        function: "detect_gateway",
        perl: &[
            r#"[ -z "$gateway" -a -n "$2" ] && gateway=$(find_gateway $($IP -4 route list dev $interface table $2 2>/dev/null | grep ^default))"#,
            r#"[ -n "$gateway" ] || gateway=$(find_nexthop $interface)"#,
            r#"[ -n "$gateway" ] && echo $gateway"#,
        ],
        rust: &[
            r#"valid_gateway "$gateway" || gateway="#,
            r#"[ -z "$gateway" -a -n "$2" ] && gateway=$(find_gateway $($IP -4 route list dev $interface table $2 2>/dev/null | grep ^default))"#,
            r#"valid_gateway "$gateway" || gateway="#,
            r#"[ -n "$gateway" ] || gateway=$(find_nexthop $interface)"#,
            r#"valid_gateway "$gateway" && echo $gateway"#,
        ],
    },
    GlobalAcceptedBlock {
        family: 6,
        function: "detect_gateway",
        perl: &[
            r#"[ -n "$gateway" ] || gateway=$(find_gateway $($IP -6 route list dev $interface 2>/dev/null | grep '^default'))"#,
            r#"[ -n "$gateway" ] || gateway=$(find_nexthop $interface)"#,
            r#"[ -n "$gateway" ] && echo $gateway"#,
        ],
        rust: &[
            r#"valid_gateway "$gateway" || gateway="#,
            r#"[ -n "$gateway" ] || gateway=$(find_gateway $($IP -6 route list dev $interface 2>/dev/null | grep '^default'))"#,
            r#"valid_gateway "$gateway" || gateway="#,
            r#"[ -n "$gateway" ] || gateway=$(find_nexthop $interface)"#,
            r#"valid_gateway "$gateway" && echo $gateway"#,
        ],
    },
];

/// Runtime functions of every generated script of a family (4 or 6, 0 for
/// both) that shorewallng does not have (share/runtime/CHANGES): removed
/// from the Perl script before comparing.
pub const GLOBAL_REMOVED_FUNCTIONS: &[(u8, &str)] = &[
    // DISABLE_IPV6 is not an option of shorewallng
    (4, "disable_ipv6"),
];

/// Runtime functions that shorewallng adds to every generated script of a
/// family (4 or 6, 0 for both) (share/runtime/CHANGES): removed from the
/// Rust script before comparing. Each must still be in the runtime files
/// (`added_functions_are_in_the_runtime`).
pub const GLOBAL_ADDED_FUNCTIONS: &[(u8, &str)] = &[
    // lib.runtime: the address check of detect_gateway (one per family)
    (0, "valid_gateway"),
    // prog.footer: creates SUBSYSLOCK, never through a symbolic link
    (0, "touch_subsyslock"),
];

/// Variables that the Perl scripts of both families set in `initialize`
/// from an option that shorewallng does not have: every `NAME=...` line of
/// them is removed from the Perl script before comparing.
pub const GLOBAL_REMOVED_VARIABLES: &[&str] = &["DISABLE_IPV6"];

/// Remove the `GLOBAL_REMOVED_FUNCTIONS` and the `GLOBAL_REMOVED_VARIABLES`
/// settings from the Perl script (a function of the other family is not in
/// it).
fn apply_global_removals(p: &mut Functions) {
    p.retain(|(name, _)| !GLOBAL_REMOVED_FUNCTIONS.iter().any(|(_, n)| n == name));
    for (name, lines) in p.iter_mut() {
        if name == "initialize" {
            lines.retain(|l| !GLOBAL_REMOVED_VARIABLES.iter().any(|v| l.starts_with(&format!("{}=", v))));
        }
    }
}

/// The start-up log writes of progress_message, progress_message2 and
/// progress_message3 (Perl side).
const STARTUP_LOG_WRITE: [&[&str]; 3] = [
    &[r#"if [ $LOG_VERBOSITY -gt 1 ]; then"#, r#"timestamp="$(date +'%b %e %T') ""#, r#"echo "${timestamp}$@" >> $STARTUP_LOG"#, r#"fi"#],
    &[r#"if [ $LOG_VERBOSITY -gt 0 ]; then"#, r#"timestamp="$(date +'%b %e %T') ""#, r#"echo "${timestamp}$@" >> $STARTUP_LOG"#, r#"fi"#],
    &[r#"if [ $LOG_VERBOSITY -ge 0 ]; then"#, r#"timestamp="$(date +'%b %e %T') ""#, r#"echo "${timestamp}$@" >> $STARTUP_LOG"#, r#"fi"#],
];

/// The start-up log write of an error (startup_error, fatal_error).
const STARTUP_LOG_ERROR: &[&str] = &[r#"if [ $LOG_VERBOSITY -ge 0 ]; then"#, r#"timestamp="$(date +'%b %e %T') ""#, r#"echo "${timestamp}  ERROR: $@" >> $STARTUP_LOG"#, r#"fi"#];

/// fatal_error's message to the system log.
const SYSLOG_ERROR: &[&str] = &[r#"if [ -n "$SW_SYSLOG_ERRORS" ]; then"#, r#"mylogger daemon.err "ERROR: $*""#, r#"fi"#];

/// startup_error's message to the system log.
const SYSLOG_STARTUP_ERROR: &[&str] = &[r#"if [ -n "$SW_SYSLOG_ERRORS" ]; then"#, r#"mylogger daemon.err "ERROR: $*: Firewall state not changed""#, r#"fi"#];

fn normalize_block(lines: &[&str]) -> Vec<String> {
    lines.iter().map(|l| normalize_ws(l)).collect()
}

/// Where the run `block` starts in `lines`.
fn find_block(lines: &[String], block: &[String]) -> Option<usize> {
    if block.is_empty() || block.len() > lines.len() {
        return None;
    }
    (0..=lines.len() - block.len()).find(|&i| lines[i..i + block.len()] == *block)
}

/// Replace the Perl run of every `GLOBAL_ACCEPTED_BLOCKS` and
/// `GLOBAL_CONDITIONAL_BLOCKS` entry by its Rust run, in each function of
/// its name (an entry of the other family finds nothing to replace).
fn apply_global_blocks(p: &mut Functions) {
    for b in GLOBAL_ACCEPTED_BLOCKS.iter().chain(GLOBAL_CONDITIONAL_BLOCKS) {
        let (from, to) = (normalize_block(b.perl), normalize_block(b.rust));
        for (name, lines) in p.iter_mut() {
            if name != b.function {
                continue;
            }
            if let Some(i) = find_block(lines, &from) {
                lines.splice(i..i + from.len(), to.iter().cloned());
            }
        }
    }
}

/// The Perl sides of the `GLOBAL_ACCEPTED_COMMANDS` of `family` (4 or 6)
/// that do not occur in `perl`, and the first Perl line of each
/// `GLOBAL_ACCEPTED_BLOCKS` entry whose run its function does not contain.
pub fn global_accepted_unused(perl: &str, env: &Env, family: u8) -> Vec<String> {
    let p = normalize(perl, &env.perl_cfg, None, true);
    let mut unused: Vec<String> = GLOBAL_ACCEPTED_COMMANDS
        .iter()
        .filter(|g| g.family == 0 || g.family == family)
        .map(|g| normalize_ws(g.perl))
        .filter(|from| !p.iter().flat_map(|f| f.1.iter()).any(|l| l == from))
        .collect();
    for b in GLOBAL_ACCEPTED_BLOCKS.iter().filter(|b| b.family == 0 || b.family == family) {
        let from = normalize_block(b.perl);
        if !p.iter().any(|(name, lines)| name == b.function && find_block(lines, &from).is_some()) {
            unused.push(format!("{}: {}", b.function, from[0]));
        }
    }
    for (_, f) in GLOBAL_REMOVED_FUNCTIONS.iter().filter(|(f, _)| *f == 0 || *f == family) {
        if !p.iter().any(|(name, _)| name == f) {
            unused.push(format!("removed function {}", f));
        }
    }
    for v in GLOBAL_REMOVED_VARIABLES {
        if !p.iter().any(|(name, lines)| name == "initialize" && lines.iter().any(|l| l.starts_with(&format!("{}=", v)))) {
            unused.push(format!("removed variable {}", v));
        }
    }
    unused
}

/// `compare`, with accepted command differences: each Perl command line equal
/// (after normalization) to the Perl side of an entry is replaced by the
/// entry's Rust side before comparing. An entry that matches no Perl line is
/// itself reported, so stale entries cannot hide anything.
pub fn compare_accepting(perl: &str, rust: &str, env: &Env, accepted: &[AcceptedCommand]) -> Option<String> {
    let mut p = normalize(perl, &env.perl_cfg, None, true);
    let r = normalize(rust, &env.rust_cfg, Some(env.rust_share_parent), false);
    let mut report = Vec::new();
    for g in GLOBAL_ACCEPTED_COMMANDS {
        let (from, to) = (normalize_ws(g.perl), normalize_ws(g.rust));
        for line in p.iter_mut().flat_map(|f| f.1.iter_mut()) {
            if *line == from {
                *line = to.clone();
            }
        }
    }
    apply_global_blocks(&mut p);
    apply_global_removals(&mut p);
    let mut r = r;
    r.retain(|(name, _)| !GLOBAL_ADDED_FUNCTIONS.iter().any(|(_, f)| f == name));
    for (from, to) in accepted {
        let (from, to) = (normalize_ws(from), normalize_ws(to));
        let mut used = false;
        for (_, lines) in p.iter_mut() {
            let before = lines.len();
            if to.is_empty() {
                // an empty Rust side: the Rust script has no such line
                lines.retain(|l| *l != from);
                used |= lines.len() != before;
                continue;
            }
            if from.contains(ACCEPTED_NEXT_LINE.trim()) {
                // a run of consecutive lines
                let run_from: Vec<String> = from.split(ACCEPTED_NEXT_LINE.trim()).map(normalize_ws).collect();
                let run_to: Vec<String> = to.split(ACCEPTED_NEXT_LINE.trim()).map(normalize_ws).collect();
                assert_eq!(run_from.len(), run_to.len(), "accepted_command: both sides need the same number of lines: {}", from);
                let mut start = 0;
                while let Some(i) = find_block(&lines[start..], &run_from) {
                    let at = start + i;
                    lines.splice(at..at + run_from.len(), run_to.iter().cloned());
                    start = at + run_to.len();
                    used = true;
                }
                continue;
            }
            for line in lines.iter_mut() {
                if *line == from {
                    *line = to.clone();
                    used = true;
                }
            }
        }
        if !used {
            report.push(format!("accepted_command matches no Perl command: {}", from));
        }
    }
    let pn: Vec<&str> = p.iter().map(|f| f.0.as_str()).collect();
    let rn: Vec<&str> = r.iter().map(|f| f.0.as_str()).collect();
    if pn != rn {
        let pm: BTreeMap<&str, ()> = pn.iter().map(|n| (*n, ())).collect();
        let rm: BTreeMap<&str, ()> = rn.iter().map(|n| (*n, ())).collect();
        let missing: Vec<&&str> = pm.keys().filter(|k| !rm.contains_key(*k)).collect();
        let extra: Vec<&&str> = rm.keys().filter(|k| !pm.contains_key(*k)).collect();
        report.push(format!("function lists differ: missing {:?}, extra {:?}, perl order {:?} rust order {:?}", missing, extra, pn.len(), rn.len()));
    }
    // functions may be defined twice (the IPv4 and IPv6 variants): pair them by position
    for (idx, (name, plines)) in p.iter().enumerate() {
        let Some((_, rlines)) = r.get(idx).filter(|(n, _)| n == name) else { continue };
        if plines != rlines {
            let mut i = 0;
            while i < plines.len() && i < rlines.len() && plines[i] == rlines[i] {
                i += 1;
            }
            report.push(format!(
                "function {}: first difference at command {}\n    perl: {}\n    rust: {}",
                name,
                i + 1,
                plines.get(i).map(String::as_str).unwrap_or("<end>"),
                rlines.get(i).map(String::as_str).unwrap_or("<end>")
            ));
        }
    }
    if report.is_empty() {
        None
    } else {
        Some(report.join("\n"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env() -> Env<'static> {
        Env { perl_cfg: "/PERLREF/cfg-x/".into(), rust_cfg: "/r/config/".into(), rust_share_parent: "/r/share" }
    }

    /// Every function that GLOBAL_ADDED_FUNCTIONS takes out of the Rust
    /// scripts is defined in the runtime files: once, or (family 0) once
    /// for each family.
    #[test]
    fn added_functions_are_in_the_runtime() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("share/runtime");
        let text: String = ["lib.runtime", "lib.common", "prog.footer"].iter().map(|f| std::fs::read_to_string(root.join(f)).unwrap()).collect();
        for (family, f) in GLOBAL_ADDED_FUNCTIONS {
            let n = text.lines().filter(|l| l.starts_with(&format!("{}()", f))).count();
            assert!(n == 1 || (*family == 0 && n == 2), "{}: {} definitions", f, n);
        }
    }

    #[test]
    fn comments_blank_lines_whitespace_and_progress_messages_are_ignored() {
        let a = "#!/bin/sh\n# c\nfoo()\n{\n    progress_message2 Hello there\n\tbar   baz\n}\n";
        let b = "#!/bin/sh\nfoo()\n{\n\n  # other\n  progress_message2 Something else\n  bar baz\n}\n";
        assert_eq!(compare(a, b, &env()), None);
    }

    #[test]
    fn a_changed_command_is_reported_with_its_function() {
        let a = "foo()\n{\n    echo 1\n}\n";
        let b = "foo()\n{\n    echo 2\n}\n";
        let d = compare(a, b, &env()).unwrap();
        assert!(d.contains("function foo"), "{}", d);
        assert!(d.contains("echo 1") && d.contains("echo 2"));
    }

    #[test]
    fn missing_function_is_reported() {
        let d = compare("foo()\n{\n    true\n}\n", "bar()\n{\n    true\n}\n", &env()).unwrap();
        assert!(d.contains("function lists differ"), "{}", d);
    }

    #[test]
    fn paths_and_products_are_substituted() {
        let a = "initialize()\n{\n    g_confdir=/PERLREF/etc/shorewall\n    g_product=Shorewall\n    set_state Started /PERLREF/cfg-x/\n}\n";
        let b = "initialize()\n{\n    g_confdir=/etc/shorewallng\n    g_product=Shorewallng\n    set_state Started /r/config/\n}\n";
        assert_eq!(compare(a, b, &env()), None);
    }

    #[test]
    fn accepted_commands_replace_exact_perl_lines_only() {
        let a = "foo()\n{\n    run_ip rule add eth2:[::1] pref 1\n    echo x\n}\n";
        let b = "foo()\n{\n    run_ip rule add iif eth2 from ::1 pref 1\n    echo x\n}\n";
        let acc = vec![("run_ip  rule add eth2:[::1] pref 1".to_string(), "run_ip rule add iif eth2 from ::1 pref 1".to_string())];
        assert!(compare(a, b, &env()).is_some());
        assert_eq!(compare_accepting(a, b, &env(), &acc), None);
        // the Rust side must still match exactly
        let c = b.replace("pref 1", "pref 2");
        assert!(compare_accepting(a, &c, &env(), &acc).is_some());
        // an entry that matches nothing is reported
        let stale = vec![("no such line".to_string(), "x".to_string())];
        let d = compare_accepting(a, a, &env(), &stale).unwrap();
        assert!(d.contains("matches no Perl command"), "{}", d);
        // an empty Rust side: the line is gone from the Rust script
        let gone = vec![("echo x".to_string(), String::new())];
        assert_eq!(compare_accepting(a, &b.replace("    echo x\n", ""), &env(), &acc.iter().cloned().chain(gone.clone()).collect::<Vec<_>>()), None);
        assert!(compare_accepting(a, b, &env(), &acc.iter().cloned().chain(gone.clone()).collect::<Vec<_>>()).is_some());
        let d = compare_accepting(b, b, &env(), &[("no such line".to_string(), String::new())]).unwrap();
        assert!(d.contains("matches no Perl command"), "{}", d);
    }

    #[test]
    fn global_accepted_commands_apply_everywhere() {
        let body = |side: &dyn Fn(&GlobalAccepted) -> &'static str, family: u8| -> String {
            let lines: Vec<String> = GLOBAL_ACCEPTED_COMMANDS.iter().filter(|g| g.family == 0 || g.family == family).map(|g| format!("\t{}\n", side(g))).collect();
            format!("load_kernel_modules()\n{{\n{}}}\n", lines.concat())
        };
        let blocks = |side: &dyn Fn(&GlobalAcceptedBlock) -> &'static [&'static str]| -> String {
            GLOBAL_ACCEPTED_BLOCKS.iter().map(|b| format!("{}()\n{{\n    true\n\t{}\n    false\n}}\n", b.function, side(b).join("\n\t"))).collect()
        };
        let (pb, rb) = (blocks(&|b| b.perl), blocks(&|b| b.rust));
        // the removed functions of a family and the removed variables, and
        // what is left of them on the Rust side
        let removed_functions = |family: u8| GLOBAL_REMOVED_FUNCTIONS.iter().filter(|(f, _)| *f == 0 || *f == family).map(|(_, n)| format!("{}()\n{{\n    true\n}}\n", n)).collect::<String>();
        let pv: String = GLOBAL_REMOVED_VARIABLES.iter().map(|v| format!("\t{}=\"x\"\n", v)).collect();
        let (pr, rr) = (format!("initialize()\n{{\n    true\n{}}}\n", pv), "initialize()\n{\n    true\n}\n");
        let removals = |family: u8| GLOBAL_REMOVED_FUNCTIONS.iter().filter(|(f, _)| *f == 0 || *f == family).count() + GLOBAL_REMOVED_VARIABLES.len();
        for family in [4, 6] {
            let a = body(&|g| g.perl, family) + &pb + &removed_functions(family) + &pr;
            let b = body(&|g| g.rust, family) + &rb + rr;
            assert_eq!(compare(&a, &b, &env()), None);
            assert!(global_accepted_unused(&a, &env(), family).is_empty());
            // the other family's entries are missing from this script
            let other = GLOBAL_REMOVED_FUNCTIONS.iter().filter(|(f, _)| *f == 10 - family).count();
            assert_eq!(global_accepted_unused(&a, &env(), 10 - family).len(), 1 + other, "{}", family);
            // a removed function or variable on the Rust side is a difference
            assert!(compare(&a, &(b.clone() + &pr), &env()).is_some());
        }
        assert!(compare("disable_ipv6()\n{\n    true\n}\n", "", &env()).is_none());
        let commands = GLOBAL_ACCEPTED_COMMANDS.iter().filter(|g| g.family != 6).count();
        let n = commands + GLOBAL_ACCEPTED_BLOCKS.iter().filter(|b| b.family != 6).count() + removals(4);
        assert_eq!(global_accepted_unused("foo()\n{\n    true\n}\n", &env(), 4).len(), n);
        let a = body(&|g| g.perl, 4);
        // the old line on the Rust side is still a difference
        assert!(compare(&a, &a, &env()).is_some());
        // so is the old block, and a block outside its function is not accepted
        assert!(compare(&pb, &pb, &env()).is_some());
        let moved = pb.replace("mutex_on()", "other()");
        assert!(compare(&moved, &rb.replace("mutex_on()", "other()"), &env()).is_some());
        let mutex_on = GLOBAL_ACCEPTED_BLOCKS.iter().filter(|b| b.function == "mutex_on").count();
        assert_eq!(global_accepted_unused(&moved, &env(), 4).len(), commands + mutex_on + removals(4));
        // a block of the other family is not required
        let n6 = GLOBAL_ACCEPTED_COMMANDS.iter().filter(|g| g.family != 4).count() + GLOBAL_ACCEPTED_BLOCKS.iter().filter(|b| b.family != 4).count() + removals(6);
        assert_eq!(global_accepted_unused("foo()\n{\n    true\n}\n", &env(), 6).len(), n6);
        assert!(n6 < GLOBAL_ACCEPTED_COMMANDS.len() + GLOBAL_ACCEPTED_BLOCKS.len() + GLOBAL_REMOVED_FUNCTIONS.len() + GLOBAL_REMOVED_VARIABLES.len());
    }

    #[test]
    fn ruleset_here_documents_are_left_to_the_canonicalizer() {
        let a = "setup_netfilter()\n{\n    cat >&3 << __EOF__\n-A INPUT -j ACCEPT\n__EOF__\n    done_it\n}\n";
        let b = "setup_netfilter()\n{\n    cat >&3 << __EOF__\n-A INPUT -j DROP\n__EOF__\n    done_it\n}\n";
        assert_eq!(compare(a, b, &env()), None);
    }
}
