// SPDX-License-Identifier: GPL-2.0-or-later
//! Unit tests for the ruleset canonicalizer (tests/support/canon.rs).

#[path = "support/canon.rs"]
mod canon;

use canon::*;

fn preview(text: &str) -> Ruleset {
    canonicalize(text, Source::Preview).unwrap().remove("preview").unwrap()
}

fn wrap(rules: &str) -> String {
    format!("cat << __EOF__ >&3\n*filter\n:INPUT DROP [0:0]\n:OUTPUT ACCEPT [0:0]\n{}\nCOMMIT\n__EOF__\n", rules)
}

fn rule_of(rs: &Ruleset, chain: &str, i: usize) -> String {
    match &rs.tables["filter"].chains[chain].items[i] {
        Item::Rule(r) => r.clone(),
        other => panic!("not a rule: {:?}", other),
    }
}

fn equal(a: &str, b: &str) -> bool {
    let ca: Canon = [("p".to_string(), preview(&wrap(a)))].into();
    let cb: Canon = [("p".to_string(), preview(&wrap(b)))].into();
    compare(&ca, &cb, &Accepted::default()).is_none()
}

#[test]
fn shell_words_handles_quotes() {
    assert_eq!(shell_words(r#"-A x -m comment --comment "a b" -j 'LOG'"#).unwrap(), ["-A", "x", "-m", "comment", "--comment", "a b", "-j", "LOG"]);
    assert!(shell_words("\"open").is_err());
}

#[test]
fn comments_are_dropped() {
    assert!(equal("-A INPUT -p tcp -j ACCEPT -m comment --comment \"x\"", "-A INPUT -p tcp -j ACCEPT"));
    assert!(equal("-A INPUT -p 6 -m comment --comment \"x\" --dport 22 -j ACCEPT", "-A INPUT -p 6 --dport 22 -j ACCEPT"));
}

#[test]
fn protocol_names_and_numbers_agree() {
    assert!(equal("-A INPUT -p tcp -j ACCEPT", "-A INPUT -p 6 -j ACCEPT"));
    assert!(equal("-A INPUT -p ipv6-icmp -j ACCEPT", "-A INPUT -p 58 -j ACCEPT"));
    assert!(!equal("-A INPUT -p tcp -j ACCEPT", "-A INPUT -p udp -j ACCEPT"));
}

#[test]
fn host_prefixes_and_ports_normalize() {
    assert!(equal("-A INPUT -s 1.2.3.4/32 -j DROP", "-A INPUT -s 1.2.3.4 -j DROP"));
    assert!(equal("-A INPUT -s 2001:db8::1/128 -j DROP", "-A INPUT -s 2001:db8::1 -j DROP"));
    assert!(!equal("-A INPUT -s 1.2.3.0/24 -j DROP", "-A INPUT -s 1.2.3.0/25 -j DROP"));
    assert!(equal("-A INPUT -p tcp --dport domain -j ACCEPT", "-A INPUT -p tcp --dport 53 -j ACCEPT"));
    assert!(equal("-A INPUT -p tcp -m multiport --dports 22 -j ACCEPT", "-A INPUT -p tcp --dport 22 -j ACCEPT"));
    assert!(equal("-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT", "-A INPUT -p tcp --dport 22 -j ACCEPT"));
    assert!(!equal("-A INPUT -p tcp --dport 22 -j ACCEPT", "-A INPUT -p tcp --dport 23 -j ACCEPT"));
}

#[test]
fn marks_hex_and_decimal() {
    assert!(equal("-A INPUT -j MARK --set-mark 255/0xff", "-A INPUT -j MARK --set-mark 0xff/0xff"));
    assert!(equal("-A INPUT -m mark --mark 16 -j ACCEPT", "-A INPUT -m mark --mark 0x10 -j ACCEPT"));
    assert!(!equal("-A INPUT -m mark --mark 16 -j ACCEPT", "-A INPUT -m mark --mark 0x11 -j ACCEPT"));
}

#[test]
fn stateless_matches_sort_but_stateful_keep_position() {
    assert!(equal(
        "-A INPUT -i eth0 -m conntrack --ctstate NEW -p tcp -j ACCEPT",
        "-A INPUT -p tcp -m conntrack --ctstate NEW -i eth0 -j ACCEPT"
    ));
    assert!(equal(
        "-A INPUT -m conntrack --ctstate NEW,RELATED -j ACCEPT",
        "-A INPUT -m conntrack --ctstate RELATED,NEW -j ACCEPT"
    ));
    // limit moved across a stateless match changes behaviour
    assert!(!equal(
        "-A INPUT -m limit --limit 1/sec -m mark --mark 1 -j ACCEPT",
        "-A INPUT -m mark --mark 1 -m limit --limit 1/sec -j ACCEPT"
    ));
    assert!(equal(
        "-A INPUT -m limit --limit 1/sec -m mark --mark 1 -m conntrack --ctstate NEW -j ACCEPT",
        "-A INPUT -m limit --limit 1/sec -m conntrack --ctstate NEW -m mark --mark 1 -j ACCEPT"
    ));
}

#[test]
fn rule_order_is_significant() {
    assert!(!equal("-A INPUT -p tcp -j ACCEPT\n-A INPUT -p udp -j DROP", "-A INPUT -p udp -j DROP\n-A INPUT -p tcp -j ACCEPT"));
}

#[test]
fn negation_forms_agree() {
    assert!(equal("-A INPUT -s ! 1.2.3.4 -j DROP", "-A INPUT ! -s 1.2.3.4 -j DROP"));
}

#[test]
fn generated_chains_renamed_by_first_reference() {
    let a = "-A INPUT -j ~comb1\n-A INPUT -j ~comb2\n-A ~comb1 -j ACCEPT\n-A ~comb2 -j DROP";
    let b = "-A INPUT -j %x\n-A INPUT -j %y\n-A %x -j ACCEPT\n-A %y -j DROP";
    let wa = format!("cat << __EOF__ >&3\n*filter\n:INPUT DROP [0:0]\n:~comb1 - [0:0]\n:~comb2 - [0:0]\n{}\nCOMMIT\n__EOF__\n", a);
    let wb = format!("cat << __EOF__ >&3\n*filter\n:INPUT DROP [0:0]\n:%x - [0:0]\n:%y - [0:0]\n{}\nCOMMIT\n__EOF__\n", b);
    let ca: Canon = [("p".to_string(), preview(&wa))].into();
    let cb: Canon = [("p".to_string(), preview(&wb))].into();
    assert!(compare(&ca, &cb, &Accepted::default()).is_none());
    // swapped targets are a real difference
    let wc = wb.replace("-A %x -j ACCEPT", "-A %x -j REJECT");
    let cc: Canon = [("p".to_string(), preview(&wc))].into();
    assert!(compare(&ca, &cc, &Accepted::default()).is_some());
}

#[test]
fn unreferenced_empty_chains_dropped() {
    let a = wrap(":unused - [0:0]\n-A INPUT -j ACCEPT");
    let b = wrap("-A INPUT -j ACCEPT");
    let ca: Canon = [("p".to_string(), preview(&a))].into();
    let cb: Canon = [("p".to_string(), preview(&b))].into();
    assert!(compare(&ca, &cb, &Accepted::default()).is_none());
    // a referenced empty chain is kept
    let c = wrap(":used - [0:0]\n-A INPUT -j used");
    let rs = preview(&c);
    assert!(rs.tables["filter"].chains.contains_key("used"));
}

#[test]
fn policy_differences_reported() {
    let a: Canon = [("p".to_string(), preview(&wrap("-A INPUT -j ACCEPT")))].into();
    let b: Canon = [("p".to_string(), preview(&wrap("-A INPUT -j ACCEPT").replace(":INPUT DROP", ":INPUT ACCEPT")))].into();
    let d = compare(&a, &b, &Accepted::default()).unwrap();
    assert!(d.contains("chain INPUT"), "{}", d);
}

#[test]
fn recognised_shell_becomes_template_items() {
    let text = "cat << __EOF__ >&3\n*filter\n:Broadcast - [0:0]\n-A Broadcast -j DROP\n__EOF__\n\n    for address in $ALL_BCASTS; do\n\techo \"-A Broadcast -d $address -j DROP\" >&3\n    done\n\n    [ -f ${VARDIR}/.dynamic ] && cat ${VARDIR}/.dynamic >&3\n\ncat << __EOF__ >&3\nCOMMIT\n__EOF__\n";
    let rs = preview(text);
    let items = &rs.tables["filter"].chains["Broadcast"].items;
    assert_eq!(items.len(), 3);
    assert!(matches!(&items[1], Item::Loop { var, list, rules } if var == "address" && list == "$ALL_BCASTS" && rules.len() == 1));
    assert!(matches!(&items[2], Item::Include(f) if f == "${VARDIR}/.dynamic"));
    assert_eq!(rule_of(&rs, "Broadcast", 0), "-j DROP");
}

#[test]
fn unknown_shell_in_preview_fails_loudly() {
    let text = "cat << __EOF__ >&3\n*filter\n__EOF__\n    if [ -n \"$x\" ]; then\n";
    let e = canonicalize(text, Source::Preview).unwrap_err();
    assert!(e.contains("unrecognized shell"), "{}", e);
}

#[test]
fn script_mode_groups_by_function_and_ignores_other_heredocs() {
    let text = "foo()\n{\n    cat > ${VARDIR}/zones << __EOF__\nfw firewall\n__EOF__\n}\nsetup_netfilter()\n{\ncat >&3 << __EOF__\n*filter\n:INPUT DROP [0:0]\n-A INPUT -j ACCEPT\nCOMMIT\n__EOF__\n}\nstop_firewall() {\ncat >&3 << __EOF__\n*filter\n:INPUT DROP [0:0]\nCOMMIT\n__EOF__\n}\n";
    let c = canonicalize(text, Source::Script).unwrap();
    assert_eq!(c.keys().cloned().collect::<Vec<_>>(), ["setup_netfilter", "stop_firewall"]);
}

#[test]
fn renames_do_not_double_apply() {
    assert_eq!(apply_renames("/var/lib/shorewall6/x /var/lib/shorewall/y"), "/var/lib/shorewallng6/x /var/lib/shorewallng/y");
    assert_eq!(apply_renames("/var/lib/shorewallng/y /etc/shorewall.conf shorewall6.conf"), "/var/lib/shorewallng/y /etc/shorewallng.conf shorewallng6.conf");
    // the netfilter chain called "shorewall" is untouched
    assert_eq!(apply_renames("-A shorewall -j ACCEPT"), "-A shorewall -j ACCEPT");
}
