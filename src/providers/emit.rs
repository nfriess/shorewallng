// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! Writing the provider parts of the script from the data that `parse.rs`
//! left in `ProvState` (Perl: Providers.pm, the `emit` calls).

use super::*;
use crate::config::conf::Opt;
use crate::script::quote::shell_word;
use crate::script::writer::Writer;
use crate::ruleset::RuleSet;
use crate::context::Ctx;

/// Whether the next balance or weighted fallback provider starts
/// `DEFAULT_ROUTE` or `FALLBACK_ROUTE`.
struct FirstRoutes {
    default: bool,
    fallback: bool,
}

/// The provider functions and `enable_provider()`/`disable_provider()`; the
/// script has them after the tc device functions.
// Perl: Providers.pm::process_providers
pub fn functions(ctx: &Ctx, rs: &RuleSet, w: &mut Writer) {
    if rs.prov.blank_line {
        w.emit("");
    }
    let mut first = FirstRoutes { default: true, fallback: true };
    for name in &rs.prov.order {
        add_a_provider(ctx, rs, w, &rs.prov.table[name], &mut first);
    }
    enable_disable_provider(ctx, rs, w);
}

/// The provider part of `setup_routing_and_traffic_shaping()`, before the
/// traffic-shaping part (`w` is at the function's level).
// Perl: Providers.pm::setup_providers
pub fn routing(ctx: &Ctx, rs: &RuleSet, w: &mut Writer) {
    w.push_indent();
    routing1(ctx, rs, w);
    w.pop_indent();
}

fn routing1(ctx: &Ctx, rs: &RuleSet, w: &mut Writer) {
    let prov = &rs.prov;
    if prov.providers > 0 {
        w.emit("\nif [ -z \"$g_noroutes\" ]; then");
        w.push_indent();
        start_providers(ctx, rs, w);
        if !ctx.cfg.conf.null_route_rfc1918.is_empty() {
            setup_null_routing(ctx, rs, w);
            w.emit("");
        }
        if !prov.order.is_empty() {
            for n in &prov.order {
                w.emit(&format!("start_{}_{}", prov.table[n].what, n));
            }
            w.emit("");
        }
        finish_providers(ctx, rs, w);
        w.emit("\nrun_ip route flush cache");
        w.pop_indent();
        w.emit("fi");
    } else {
        w.emit("\nif [ -z \"$g_noroutes\" ]; then");
        w.push_indent();
        w.emit("undo_routing");
        w.emit(&format!("restore_default_route {}", ctx.cfg.conf.text(Opt::UseDefaultRt)));
        if prov.pseudoproviders > 0 {
            w.emit("");
            for n in &prov.order {
                w.emit(&format!("start_{}_{}", prov.table[n].what, n));
            }
        }
        let standard_routes = !prov.table["main"].routes.is_empty() || !prov.table["default"].routes.is_empty();
        if !ctx.cfg.conf.null_route_rfc1918.is_empty() {
            w.emit("");
            setup_null_routing(ctx, rs, w);
            if !standard_routes {
                w.emit("\nrun_ip route flush cache");
            }
        }
        if standard_routes {
            for p in ["main", "default"] {
                self::standard_routes(ctx, rs, w, p);
            }
            w.emit("\nrun_ip route flush cache");
        }
        w.pop_indent();
        w.emit("fi");
    }
}

/// The selector of an rtrules entry in `ip rule`: source, destination, mark
/// and priority.
// Perl: Providers.pm::add_an_rtrule1
fn rule_selector(ctx: &Ctx, r: &RtRule) -> String {
    let source = match &r.source {
        RuleSource::All => format!("from {}", allip(ctx.family)),
        RuleSource::From(net) => format!("from {}", net),
        RuleSource::Iif(dev) => format!("iif {}", dev),
        RuleSource::IifFrom(dev, net) => format!("iif {} from {}", dev, net),
        // Perl: record_runtime_address returns the variable followed by a space
        RuleSource::Runtime(var) => format!("from {} ", var),
    };
    let dest = r.dest.as_deref().unwrap_or(allip(ctx.family));
    let mark = r.mark.as_ref().map(|(m, k)| format!(" fwmark {}/{}", m, k)).unwrap_or_default();
    format!("{} to {}{} pref {}", source, dest, mark, r.priority)
}

/// The rtrules entries of a provider: each rule, and its undo.
fn rules(ctx: &Ctx, w: &mut Writer, p: &Provider) {
    let f = ctx.family.number();
    for r in &p.rules {
        let sel = rule_selector(ctx, r);
        if r.persistent || ctx.cfg.conf.delete_then_add {
            w.emit(&format!("qt $IP -{} rule del {}", f, sel));
        }
        w.emit(&format!("run_ip rule add {} table {}", sel, p.id));
        w.emit(&format!("echo \"$IP -{} rule del {} > /dev/null 2>&1\" >> ${{VARDIR}}/undo_{}_routing", f, sel, p.name));
    }
}

/// A routes entry in `ip route`, after `replace` or `del`.
// Perl: Providers.pm::add_a_route
fn route_spec(p: &Provider, r: &Route) -> String {
    match &r.via {
        RouteVia::Gateway { gateway, device: Some(dev) } => format!("{} via {} dev {} table {}", r.dest, gateway, dev, p.id),
        RouteVia::Gateway { gateway, device: None } => format!("{} via {} table {}", r.dest, gateway, p.id),
        RouteVia::Null(kind) => format!("{} {} table {}", kind, r.dest, p.id),
        RouteVia::Device(dev) => format!("{} dev {} table {}", r.dest, dev, p.id),
    }
}

fn route_add(p: &Provider, r: &Route) -> String {
    format!("run_ip route replace {}", route_spec(p, r))
}

/// The routes entries of a provider: each route, and its undo for the
/// default, main and local tables.
fn routes(ctx: &Ctx, w: &mut Writer, p: &Provider) {
    for r in &p.routes {
        w.emit(&route_add(p, r));
        if p.number >= DEFAULT_TABLE {
            w.emit(&format!("echo \"$IP -{} route del {} > /dev/null 2>&1\" >> ${{VARDIR}}/undo_{}_routing", ctx.family.number(), route_spec(p, r), p.name));
        }
    }
}

/// One balance provider's part of `DEFAULT_ROUTE`; `first` until the first one.
// Perl: Providers.pm::balance_default_route
fn balance_default_route(rs: &RuleSet, w: &mut Writer, first: &mut bool, weight: u64, gateway: &str, interface: &str, realm: &str) {
    w.emit("");
    if *first {
        if rs.prov.balanced_providers == 1 {
            if !gateway.is_empty() {
                w.emit(&format!("DEFAULT_ROUTE=\"via {} dev {} {}\"", gateway, interface, realm));
            } else {
                w.emit(&format!("DEFAULT_ROUTE=\"dev {} {}\"", interface, realm));
            }
        } else if !gateway.is_empty() {
            w.emit(&format!("DEFAULT_ROUTE=\"nexthop via {} dev {} weight {} {}\"", gateway, interface, weight, realm));
        } else {
            w.emit(&format!("DEFAULT_ROUTE=\"nexthop dev {} weight {} {}\"", interface, weight, realm));
        }
        *first = false;
    } else if !gateway.is_empty() {
        w.emit(&format!("DEFAULT_ROUTE=\"$DEFAULT_ROUTE nexthop via {} dev {} weight {} {}\"", gateway, interface, weight, realm));
    } else {
        w.emit(&format!("DEFAULT_ROUTE=\"$DEFAULT_ROUTE nexthop dev {} weight {} {}\"", interface, weight, realm));
    }
}

/// One weighted fallback provider's part of `FALLBACK_ROUTE`; `first` until the first one.
// Perl: Providers.pm::balance_fallback_route
fn balance_fallback_route(rs: &RuleSet, w: &mut Writer, first: &mut bool, weight: i64, gateway: &str, interface: &str, realm: &str) {
    w.emit("");
    if *first {
        if rs.prov.fallback_providers == 1 {
            if !gateway.is_empty() {
                w.emit(&format!("FALLBACK_ROUTE=\"via {} dev {} {}\"", gateway, interface, realm));
            } else {
                w.emit(&format!("FALLBACK_ROUTE=\"dev {} {}\"", interface, realm));
            }
        } else if !gateway.is_empty() {
            w.emit(&format!("FALLBACK_ROUTE=\"nexthop via {} dev {} weight {} {}\"", gateway, interface, weight, realm));
        } else {
            w.emit(&format!("FALLBACK_ROUTE=\"nexthop dev {} weight {} {}\"", interface, weight, realm));
        }
        *first = false;
    } else if !gateway.is_empty() {
        w.emit(&format!("FALLBACK_ROUTE=\"$FALLBACK_ROUTE nexthop via {} dev {} weight {} {}\"", gateway, interface, weight, realm));
    } else {
        w.emit(&format!("FALLBACK_ROUTE=\"$FALLBACK_ROUTE nexthop dev {} weight {} {}\"", interface, weight, realm));
    }
}

// Perl: Providers.pm::start_provider
fn start_provider(ctx: &Ctx, w: &mut Writer, what: &str, table: &str, number: i64, id: &str, test: &str) {
    w.emit(&format!("\n#\n# Add {} {} ({})\n#", what, table, number));
    if number >= 0 {
        w.emit(&format!("start_provider_{}() {{", table));
    } else {
        w.emit(&format!("start_interface_{}() {{", table));
    }
    w.push_indent();
    w.emit(test);
    w.push_indent();
    if number >= 0 {
        w.emit(&format!("qt ip -{} route flush table {}", ctx.family.number(), id));
        w.emit(&format!("echo \"$IP -{} route flush table {} > /dev/null 2>&1\" > ${{VARDIR}}/undo_{}_routing", ctx.family.number(), id, table));
    } else {
        w.emit(&format!("> ${{VARDIR}}/undo_{}_routing", table));
    }
}

// Perl: Providers.pm::copy_table
fn copy_table(ctx: &Ctx, w: &mut Writer, duplicate: &str, number: i64, realm: &str) {
    let f = ctx.family.number();
    let filter = if ctx.family == Family::Ipv6 { "grep -vF ' cache ' | sed 's/ via :: / /' | " } else { "" };
    w.emit("");
    if !realm.is_empty() {
        w.emit(&format!("$IP -{} -o route show table {} | sed -r 's/ realm [[:alnum:]_]+//' | {}while read net route; do", f, shell_word(duplicate), filter));
    } else {
        w.emit(&format!("$IP -{} -o route show table {} | {}while read net route; do", f, shell_word(duplicate), filter));
    }
    w.emit_all(&["    case $net in", "        default)", "            ;;", "        *)"]);
    let skip = if ctx.family == Family::Ipv4 { "255.255.255.255*)" } else { "fe80:*)" };
    w.emit_all(&[
        "            case $net in",
        &format!("                {}", skip),
        "                    ;;",
        "                *)",
        &format!("                    run_ip route add table {} $net $route {}", number, realm),
        "                    ;;",
        "            esac",
    ]);
    w.emit_all(&["            ;;", "    esac", "done\n"]);
}

// Perl: Providers.pm::copy_and_edit_table
fn copy_and_edit_table(ctx: &Ctx, w: &mut Writer, duplicate: &str, id: &str, copy: &CopyRoutes, realm: &str) {
    let f = ctx.family.number();
    let filter = if ctx.family == Family::Ipv6 { "grep -vF ' cache ' | sed 's/ via :: / /' | " } else { "" };
    let bup_copy = copy.null_routes.join("|");
    let copy = copy.interfaces.join("|").replace('+', "*");
    w.emit("");
    if !realm.is_empty() {
        w.emit(&format!("$IP -{} -o route show table {} | sed -r 's/ realm [[:alnum:]_]+//' | {}while read net route; do", f, shell_word(duplicate), filter));
    } else {
        w.emit(&format!("$IP -{} -o route show table {} | {}while read net route; do", f, shell_word(duplicate), filter));
    }
    w.emit_all(&["    case $net in", "        default)", "            ;;"]);
    if !bup_copy.is_empty() {
        w.emit_all(&[&format!("        {})", bup_copy), &format!("            run_ip route add table {} $net $route {}", id, realm), "            ;;"]);
    }
    w.emit_all(&["        *)", "            case $(find_device $route) in", &format!("                {})", copy)]);
    let skip = if ctx.family == Family::Ipv4 { "255.255.255.255*)" } else { "fe80:*)" };
    w.emit_all(&[
        "                    case $net in",
        &format!("                        {}", skip),
        "                            ;;",
        "                        *)",
        &format!("                            run_ip route add table {} $net $route {}", id, realm),
        "                            ;;",
        "                    esac",
    ]);
    w.emit_all(&["                    ;;", "            esac", "            ;;", "    esac", "done\n"]);
}

/// The `/proc` settings of an interface, applied when it is enabled.
// Perl: Proc.pm::setup_interface_proc
fn setup_interface_proc(ctx: &Ctx, w: &mut Writer, interface: &str) {
    let Some(i) = ctx.zones.known_interface(interface) else { return };
    let physical = i.physical.clone();
    let mut emitted = Vec::new();
    for (opt, file) in [
        ("arp_filter", "/proc/sys/net/ipv4/conf/P/arp_filter"),
        ("arp_ignore", "/proc/sys/net/ipv4/conf/P/arp_ignore"),
        ("routefilter", "/proc/sys/net/ipv4/conf/P/rp_filter"),
        ("logmartians", "/proc/sys/net/ipv4/conf/P/log_martians"),
        ("sourceroute", "/proc/sys/net/ipv4/conf/P/accept_source_route"),
        ("forward", "/proc/sys/net/ipv6/conf/P/forwarding"),
    ] {
        if let Some(v) = i.options.get(opt) {
            emitted.push(format!("echo {} > {}", v, file.replace("/P/", &format!("/{}/", physical))));
        }
    }
    if let Some(v) = i.options.get("accept_ra") {
        emitted.push(format!("if [ -f /proc/sys/net/ipv6/conf/{}/accept_ra ]; then", physical));
        emitted.push(format!("    echo {} > /proc/sys/net/ipv6/conf/{}/accept_ra", v, physical));
        emitted.push("fi".into());
    }
    if !emitted.is_empty() {
        w.emit("if [ $COMMAND = enable ]; then");
        w.push_indent();
        for e in &emitted {
            w.emit(e);
        }
        w.pop_indent();
        w.emit("fi\n");
    }
}

fn emit_started_message(w: &mut Writer, spaces: &str, level: &str, pseudo: bool, name: &str, number: i64) {
    if pseudo {
        w.emit(&format!("{}progress_message{} \"Optional interface {} Started\"", spaces, level, name));
    } else {
        w.emit(&format!("{}progress_message{} \"Provider {} ({}) Started\"", spaces, level, name, number));
    }
}

/// What the parts of a provider's functions share: the provider, its undo
/// file, and its realm (set for a shared provider once the persistent
/// function is written, as in Perl).
struct ProvFns<'a> {
    ctx: &'a Ctx,
    rs: &'a RuleSet,
    p: &'a Provider,
    /// The family's number, for `$IP -4` and `$IP -6`.
    f: u32,
    /// `${VARDIR}/undo_<table>_routing`.
    undo: String,
    /// `Provider` or `Optional Interface`.
    label: &'static str,
    realm: String,
}

impl ProvFns<'_> {
    /// The table that a balance or weighted fallback provider's route goes
    /// in.
    fn route_table(&self) -> String {
        let k = if self.p.default != 0 {
            "default"
        } else if self.ctx.cfg.conf.use_default_rt {
            "balance"
        } else {
            "main"
        };
        self.rs.prov.table[k].id.clone()
    }
}

/// The `start_provider_X()` (and `stop_provider_X()`) functions of a provider.
// Perl: Providers.pm::add_a_provider
fn add_a_provider(ctx: &Ctx, rs: &RuleSet, w: &mut Writer, p: &Provider, first: &mut FirstRoutes) {
    let mut a = ProvFns {
        ctx,
        rs,
        p,
        f: ctx.family.number(),
        undo: format!("${{VARDIR}}/undo_{}_routing", p.name),
        label: if p.pseudo { "Optional Interface" } else { "Provider" },
        realm: String::new(),
    };
    if p.persistent {
        emit_persistent_provider(w, &a);
    }
    emit_provider_start(w, &mut a);
    emit_provider_routes(w, &a, first);
    emit_provider_source_rules(w, &a);
    emit_provider_started(w, &a);
    emit_provider_unusable(w, &a);
    if p.optional {
        emit_stop_provider(w, &a);
    }
}

/// `do_persistent_X()`: the routes and rules of a persistent provider
/// while it is disabled.
fn emit_persistent_provider(w: &mut Writer, a: &ProvFns) {
    let (ctx, p, f, undo) = (a.ctx, a.p, a.f, &a.undo);
    let (table, id, physical, gateway, gatewaycase, shared) = (p.name.as_str(), p.id.as_str(), p.physical.as_str(), p.gateway.as_str(), p.gatewaycase.as_str(), p.shared);
    let (mtu, noautosrc, address, tproxy, what, hostroute) = (p.mtu.as_str(), p.noautosrc, p.script.address.as_str(), p.tproxy, p.what, p.hostroute);
    // the realm is not set yet here
    let realm = "";
    let allip = allip(ctx.family);
    w.emit_all(&["", "#", &format!("# Persistent {} {} is currently disabled", what, table), "#", &format!("do_persistent_{}_{}() {{", what, table)]);
    w.push_indent();
    w.emit(&format!("if interface_is_up {}; then", physical));
    w.push_indent();
    if gatewaycase == "omitted" {
        if tproxy {
            w.emit(&format!("run_ip route add local {} dev {} table {}", allip, physical, id));
        } else {
            w.emit(&format!("run_ip route replace default dev {} table {}", physical, id));
        }
    }
    if !gateway.is_empty() {
        w.emit(&format!("[ -z \"{}\" ] && return\n", address));
        if hostroute {
            w.emit(&format!("run_ip route replace {} src {} dev {} {}", gateway, address, physical, mtu));
            w.emit(&format!("run_ip route replace {} src {} dev {} {}table {} {}", gateway, address, physical, mtu, id, realm));
            w.emit(&format!("echo \"$IP route del {} src {} dev {} {} > /dev/null 2>&1\" >> {}", gateway, address, physical, mtu, undo));
            w.emit(&format!("echo \"$IP route del {} src {} dev {} {}table {} {} > /dev/null 2>&1\" >> {}", gateway, address, physical, mtu, id, realm, undo));
        }
        w.emit(&format!("run_ip route replace default via {} src {} dev {} {}table {} {}", gateway, address, physical, mtu, id, realm));
        w.emit(&format!("echo \"$IP route del default via {} src {} dev {} {}table {} {} > /dev/null 2>&1\"  >> {}", gateway, address, physical, mtu, id, realm, undo));
    }
    if !noautosrc {
        if shared {
            w.emit(&format!("qt $IP -{} rule del from {}", f, address));
            w.emit(&format!("run_ip rule add from {} pref 20000 table {}", address, id));
            w.emit(&format!("echo \"$IP -{} rule del from {} pref 20000> /dev/null 2>&1\" >> {}", f, address, undo));
        } else {
            w.emit_all(&[
                "",
                &format!("find_interface_addresses {} | while read address; do", physical),
                &format!("    qt $IP -{} rule del from $address", f),
                &format!("    run_ip rule add from $address pref 20000 table {}", id),
                &format!("    echo \"$IP -{} rule del from $address pref 20000 > /dev/null 2>&1\" >> {}", f, undo),
                "    rulenum=$(($rulenum + 1))",
                "done",
            ]);
        }
    }
    if p.routes.iter().any(|r| r.persistent) {
        w.emit("");
        for r in p.routes.iter().filter(|r| r.persistent) {
            w.emit(&route_add(p, r));
        }
    }
    if p.rules.iter().any(|r| r.persistent) {
        w.emit("");
        for r in p.rules.iter().filter(|r| r.persistent) {
            let sel = rule_selector(ctx, r);
            w.emit(&format!("qt $IP -{} rule del {}", f, sel));
            w.emit(&format!("run_ip rule add {} table {}", sel, id));
        }
    }
    w.pop_indent();
    w.emit_all(&["fi\n", &format!("echo 1 > ${{VARDIR}}/{}_disabled", physical)]);
    w.pop_indent();
    w.emit("}\n");
}

/// The start of `start_provider_X()` up to the routing rule for the
/// provider's mark: the test for a usable interface, the undo file, the
/// interface's /proc settings.
fn emit_provider_start(w: &mut Writer, a: &mut ProvFns) {
    let (ctx, p, f, label) = (a.ctx, a.p, a.f, a.label);
    let (table, number, id, mark, interface, physical) = (p.name.as_str(), p.number, p.id.as_str(), p.rawmark.as_deref(), p.interface.as_str(), p.physical.as_str());
    let (optional, gateway, gatewaycase, shared) = (p.optional, p.gateway.as_str(), p.gatewaycase.as_str(), p.shared);
    let (pref, tproxy, load, pseudo, persistent) = (p.pref, p.tproxy, p.load_text(), p.pseudo, p.persistent);
    let base = p.script.dev.to_ascii_uppercase();
    let allip = allip(ctx.family);
    if shared {
        a.realm = format!("realm {}", number);
        start_provider(ctx, w, label, table, number, id, &format!("if interface_is_usable {} && [ -n \"{}\" ]; then", physical, p.mac));
    } else if pseudo {
        start_provider(ctx, w, label, table, number, id, &format!("if [ -n \"$SW_{}_IS_USABLE\" ]; then", base));
    } else {
        if optional {
            start_provider(ctx, w, label, table, number, id, &format!("if [ -n \"$SW_{}_IS_USABLE\" ]; then", base));
        } else if gatewaycase == "detect" {
            start_provider(ctx, w, label, table, number, id, &format!("if interface_is_usable {} && [ -n \"{}\" ]; then", physical, gateway));
        } else {
            start_provider(ctx, w, label, table, number, id, &format!("if interface_is_usable {}; then", physical));
        }
        if gatewaycase == "omitted" {
            if tproxy {
                w.emit(&format!("run_ip route add local {} dev {} table {}", allip, physical, id));
            } else {
                w.emit(&format!("run_ip route replace default dev {} table {}", physical, id));
            }
        }
    }

    let undo = &a.undo;
    if let Some(load) = &load {
        w.emit(&format!("echo {} > ${{VARDIR}}/{}_load", load, table));
        // (a load= provider without a mark writes 0x0)
        w.emit(&format!("echo {}/{} > ${{VARDIR}}/{}_mark", in_hex_str(mark.unwrap_or_default()), in_hex(ctx.cfg.conf.globals.provider_mask), table));
        w.emit(&format!("echo {} > ${{VARDIR}}/{}_interface", physical, table));
    }
    w.emit_all(&["", &format!("cat <<EOF >> {}", undo)]);
    w.emit_unindented("case \\$COMMAND in");
    w.emit_unindented("    enable|disable)");
    w.emit_unindented("        ;;");
    w.emit_unindented("    *)");
    if load.is_some() {
        w.emit_unindented(&format!("        rm -f ${{VARDIR}}/{}_load", physical));
        w.emit_unindented(&format!("        rm -f ${{VARDIR}}/{}_mark", physical));
    }
    w.emit_unindented(&format!("        rm -f ${{VARDIR}}/{}.status\n        ;;\nesac\nEOF", physical));
    setup_interface_proc(ctx, w, interface);

    if let Some(mark) = mark {
        let hexmark = in_hex_str(mark);
        let mask = &p.script.mark_mask;
        if persistent || ctx.cfg.conf.delete_then_add {
            w.emit(&format!("qt $IP -{} rule del fwmark {}{}", f, hexmark, mask));
        }
        w.emit(&format!("run_ip rule add fwmark {}{} pref {} table {}", hexmark, mask, pref.unwrap_or(0), id));
        w.emit(&format!("echo \"$IP -{} rule del fwmark {}{} > /dev/null 2>&1\" >> {}", f, hexmark, mask, undo));
    }
}

/// The provider's table (copied from DUPLICATE), its default route, and
/// its share of the balanced or fallback default route.
fn emit_provider_routes(w: &mut Writer, a: &ProvFns, first: &mut FirstRoutes) {
    let (ctx, rs, p, f, undo, realm) = (a.ctx, a.rs, a.p, a.f, &a.undo, &a.realm);
    let (number, id, physical, gateway, default, balance) = (p.number, p.id.as_str(), p.physical.as_str(), p.gateway.as_str(), p.default, p.balance);
    let (mtu, address, hostroute, persistent) = (p.mtu.as_str(), p.script.address.as_str(), p.hostroute, p.persistent);
    if let Some(duplicate) = p.duplicate.as_deref() {
        match &p.script.copy {
            None => copy_table(ctx, w, duplicate, number, realm),
            Some(copy) => copy_and_edit_table(ctx, w, duplicate, id, copy, realm),
        }
    }

    if !gateway.is_empty() {
        if hostroute {
            w.emit(&format!("run_ip route replace {} src {} dev {} {}", gateway, address, physical, mtu));
            w.emit(&format!("run_ip route replace {} src {} dev {} {}table {} {}", gateway, address, physical, mtu, id, realm));
        }
        w.emit(&format!("run_ip route replace default via {} src {} dev {} {}table {} {}", gateway, address, physical, mtu, id, realm));
    }

    if balance != 0 {
        balance_default_route(rs, w, &mut first.default, balance, gateway, physical, realm);
    } else if default > 0 {
        balance_fallback_route(rs, w, &mut first.fallback, default, gateway, physical, realm);
    } else if default != 0 {
        let did = rs.prov.table["default"].id.clone();
        w.emit("");
        if !gateway.is_empty() {
            if hostroute {
                w.emit(&format!("run_ip route replace {}/32 dev {} table {}", gateway, physical, did));
            }
            w.emit(&format!("run_ip route replace default via {} src {} dev {} table {} metric {}", gateway, address, physical, did, number));
            w.emit(&format!("echo \"$IP -{} route del default via {} table {} > /dev/null 2>&1\" >> {}", f, gateway, did, undo));
            if ctx.family == Family::Ipv4 {
                w.emit(&format!("echo \"$IP -4 route del {}/32 dev {} table {} > /dev/null 2>&1\" >> {}", gateway, physical, did, undo));
            }
        } else {
            w.emit(&format!("run_ip route replace default table {} dev {} metric {}", did, physical, number));
            w.emit(&format!("echo \"$IP -{} route del default dev {} table {} > /dev/null 2>&1\" >> {}", f, physical, did, undo));
        }
        if persistent {
            w.emit("g_fallback=Yes");
        }
    }

    if ctx.family == Family::Ipv6 {
        let did = rs.prov.table["default"].id.clone();
        w.emit_all(&[
            "\n",
            "if ! $IP -6 rule ls | egrep -q \"32767:[[:space:]]+from all lookup (default|253)\"; then",
            &format!("    qt $IP -6 rule add from all table {} prio 32767\n", did),
            "fi",
        ]);
    }
}

/// The routing rules for the interface's addresses (not for a `tproxy`
/// provider).
fn emit_provider_source_rules(w: &mut Writer, a: &ProvFns) {
    let (ctx, p, f, undo) = (a.ctx, a.p, a.f, &a.undo);
    let (id, physical, shared, noautosrc, loose) = (p.id.as_str(), p.physical.as_str(), p.shared, p.noautosrc, p.loose);
    let (address, tproxy, pseudo, persistent) = (p.script.address.as_str(), p.tproxy, p.pseudo, p.persistent);
    if !tproxy {
        w.emit("");
        if loose {
            if ctx.cfg.conf.delete_then_add {
                w.emit_all(&[&format!("find_interface_addresses {} | while read address; do", physical), &format!("    qt $IP -{} rule del from $address", f), "done"]);
            }
        } else if !noautosrc {
            if shared {
                if persistent {
                    w.emit_all(&[
                        &format!("if ! egrep -q \"^20000:[[:space:]]+from {} lookup {}\"; then", address, id),
                        &format!("    qt $IP -{} rule del from {} pref 20000", f, address),
                        &format!("    run_ip rule add from {} pref 20000 table {}", address, id),
                        &format!("    echo \"$IP -{} rule del from {} pref 20000> /dev/null 2>&1\" >> {} ", f, address, undo),
                        "fi",
                    ]);
                } else {
                    if ctx.cfg.conf.delete_then_add {
                        w.emit(&format!("qt $IP -{} rule del from {}", f, address));
                    }
                    w.emit(&format!("run_ip rule add from {} pref 20000 table {}", address, id));
                    w.emit(&format!("echo \"$IP -{} rule del from {} pref 20000> /dev/null 2>&1\" >> {}", f, address, undo));
                }
            } else if !pseudo {
                w.emit(&format!("find_interface_addresses {} | while read address; do", physical));
                if persistent || ctx.cfg.conf.delete_then_add {
                    w.emit(&format!("    qt $IP -{} rule del from $address", f));
                }
                w.emit_all(&[
                    &format!("    run_ip rule add from $address pref 20000 table {}", id),
                    &format!("    echo \"$IP -{} rule del from $address pref 20000 > /dev/null 2>&1\" >> {}", f, undo),
                    "    rulenum=$(($rulenum + 1))",
                    "done",
                ]);
            }
        }
    }
}

/// The provider's rtrules and routes, and the end of the usable-interface
/// branch: for an optional provider, its gateway in the balanced route,
/// the enabled exit and the reload check.
fn emit_provider_started(w: &mut Writer, a: &ProvFns) {
    let (ctx, rs, p, realm) = (a.ctx, a.rs, a.p, &a.realm);
    let (table, number, interface, physical, optional, gateway) = (p.name.as_str(), p.number, p.interface.as_str(), p.physical.as_str(), p.optional, p.gateway.as_str());
    let (default, balance, load, pseudo, persistent) = (p.default, p.balance, p.load, p.pseudo, p.persistent);
    let dev = p.script.dev.as_str();
    if !p.rules.is_empty() {
        w.emit("");
        rules(ctx, w, p);
    }
    if !p.routes.is_empty() {
        w.emit("");
        routes(ctx, w, p);
    }
    w.emit("");
    w.emit(&format!("echo 0 > ${{VARDIR}}/{}.status", physical));
    let weight: i64;
    if optional {
        w.emit_all(&["", "if [ $COMMAND = enable ]; then"]);
        w.push_indent();
        if balance != 0 || default > 0 {
            let tbl = a.route_table();
            weight = if balance != 0 { balance as i64 } else { default };
            if !gateway.is_empty() {
                w.emit(&format!("add_gateway \"nexthop via {} dev {} weight {} {}\" {}", gateway, physical, weight, realm, tbl));
            } else {
                w.emit(&format!("add_gateway \"nexthop dev {} weight {} {}\" {}", physical, weight, realm, tbl));
            }
        } else {
            weight = 1;
        }
        if load.is_some() {
            w.emit(&format!("distribute_load {} {}", perl_num(rs.prov.maxload), rs.prov.load_providers.join(" ")));
        }
        if p.script.tc {
            w.emit(&format!("setup_{}_tc", dev));
        }
        w.emit(&format!("rm -f ${{VARDIR}}/{}_disabled", physical));
        if pseudo {
            w.emit(&format!("run_enabled_exit {} {}", physical, interface));
        } else {
            w.emit(&format!("run_enabled_exit {} {} {}", physical, interface, table));
        }
        if !pseudo && ctx.cfg.conf.use_default_rt && ctx.cfg.conf.restore_default_route {
            w.emit_all(&[
                "#",
                "# We now have a viable default route in the 'default' table so delete any default routes in the main table",
                "#",
                &format!("while qt \\$IP -$family route del default table {}; do", MAIN_TABLE),
                "    true",
                "done",
                "",
            ]);
        }
        emit_started_message(w, "", "2", pseudo, table, number);
        if p.script.used_address.is_some() || p.script.used_gateway.is_some() {
            w.emit_all(&[
                "",
                "if [ -n \"$g_forcereload\" ]; then",
                &format!("    progress_message2 \"The IP address or gateway of {} has changed -- forcing reload of the ruleset\"", physical),
                "    COMMAND=reload",
                "    detect_configuration",
                "    define_firewall",
                "fi",
            ]);
        }
        w.pop_indent();
        if !pseudo {
            w.emit("else");
            w.emit(&format!("    echo {} > ${{VARDIR}}/{}_weight", weight, physical));
            if persistent {
                w.emit(&format!("    rm -f ${{VARDIR}}/{}_disabled", physical));
            }
            emit_started_message(w, "    ", "", pseudo, table, number);
        }
        w.emit("fi\n");
        if let Some(variable) = &p.script.used_address {
            w.emit(&format!("echo {} > ${{VARDIR}}/{}.address", variable, physical));
        }
        if let Some(variable) = &p.script.used_gateway {
            w.emit(&format!("echo \"{}\" > ${{VARDIR}}/{}.gateway\n", variable, physical));
        }
    } else {
        w.emit(&format!("progress_message \"Provider {} ({}) Started\"", table, number));
    }
    w.pop_indent();
}

/// The branch of `start_provider_X()` for an interface that is not usable,
/// and the end of the function.
fn emit_provider_unusable(w: &mut Writer, a: &ProvFns) {
    let (ctx, p) = (a.ctx, a.p);
    let (table, number, interface, physical, optional, gateway) = (p.name.as_str(), p.number, p.interface.as_str(), p.physical.as_str(), p.optional, p.gateway.as_str());
    let (shared, pseudo, what, persistent) = (p.shared, p.pseudo, p.what, p.persistent);
    w.emit("else");
    w.push_indent();
    w.emit(&format!("echo 1 > ${{VARDIR}}/{}.status", physical));
    if optional {
        if persistent {
            w.emit(&format!("do_persistent_{}_{}\n", what, table));
        }
        if shared {
            w.emit(&format!("error_message \"WARNING: Gateway {} is not reachable -- Provider {} ({}) not Started\"", gateway, table, number));
        } else if pseudo {
            w.emit(&format!("error_message \"WARNING: Optional Interface {} is not usable -- {} not Started\"", physical, table));
        } else {
            w.emit(&format!("error_message \"WARNING: Interface {} is not usable -- Provider {} ({}) not Started\"", physical, table, number));
        }
        if p.script.used_address.is_some() {
            // Perl: interface_address( $interface ) -- the logical name
            let variable = format!("sw_{}_address", crate::rtvars::rt_base(&ctx.zones, interface)).to_ascii_uppercase();
            w.emit(&format!("\necho ${} > ${{VARDIR}}/{}.address", variable, physical));
        }
        if p.script.used_gateway.is_some() {
            // Perl: interface_gateway( $interface ) -- the logical name
            let variable = format!("sw_{}_gateway", crate::rtvars::rt_base(&ctx.zones, interface)).to_ascii_uppercase();
            w.emit(&format!("\necho \"${}\" > ${{VARDIR}}/{}.gateway", variable, physical));
        }
    } else if shared {
        w.emit(&format!("fatal_error \"Gateway {} is not reachable -- Provider {} ({}) Cannot be Started\"", gateway, table, number));
    } else {
        w.emit(&format!("fatal_error \"Interface {} is not usable -- Provider {} ({}) Cannot be Started\"", physical, table, number));
    }
    w.pop_indent();
    w.emit("fi");
    w.pop_indent();
    w.emit(&format!("}} # End of start_{}_{}();", what, table));
}

/// `stop_provider_X()` of an optional provider.
fn emit_stop_provider(w: &mut Writer, a: &ProvFns) {
    let (rs, p, undo, realm) = (a.rs, a.p, &a.undo, &a.realm);
    let (table, number, interface, physical, gateway) = (p.name.as_str(), p.number, p.interface.as_str(), p.physical.as_str(), p.gateway.as_str());
    let (default, balance, load, pseudo, what, persistent) = (p.default, p.balance, p.load, p.pseudo, p.what, p.persistent);
    w.emit_all(&["", "#", &format!("# Stop {} {}", what, table), "#", &format!("stop_{}_{}() {{", what, table)]);
    w.push_indent();
    w.emit(&format!("if [ -f {} ]; then", undo));
    w.push_indent();
    if balance != 0 || default > 0 {
        let tbl = a.route_table();
        let weight = if balance != 0 { balance as i64 } else { default };
        let mut via = if !gateway.is_empty() { format!("via {} dev {}", gateway, physical) } else { format!("dev {}", physical) };
        if weight >= 0 {
            via.push_str(&format!(" weight {}", weight));
        }
        if !realm.is_empty() {
            via.push_str(&format!(" {}", realm));
        }
        w.emit(&format!("delete_gateway \"{}\" {} {}", via, tbl, physical));
    }
    w.emit(&format!(". {}", undo));
    if pseudo {
        w.emit(&format!("rm -f {}", undo));
    } else {
        w.emit(&format!("> {}", undo));
    }
    if load.is_some() {
        w.emit_all(&["", &format!("distribute_load {} {}", perl_num(rs.prov.maxload), rs.prov.load_providers.join(" "))]);
    }
    if persistent {
        w.emit_all(&[
            "",
            "if [ $COMMAND = disable ]; then",
            &format!("    do_persistent_{}_{}", what, table),
            "else",
            &format!("    echo 1 > ${{VARDIR}}/{}_disabled", physical),
            "fi\n",
        ]);
    }
    if p.script.tc {
        w.emit_all(&["", &format!("qt $TC qdisc del dev {} root", physical), &format!("qt $TC qdisc del dev {} ingress\n", physical)]);
    }
    w.emit(&format!("echo 1 > ${{VARDIR}}/{}.status", physical));
    if pseudo {
        w.emit(&format!("run_disabled_exit {} {}", physical, interface));
        w.emit(&format!("progress_message2 \"Optional Interface {} stopped\"", table));
    } else {
        w.emit(&format!("run_disabled_exit {} {} {}", physical, interface, table));
        w.emit(&format!("progress_message2 \"Provider {} ({}) stopped\"", table, number));
    }
    w.pop_indent();
    w.emit_all(&["else", &format!("    startup_error \"{} does not exist\"", undo), "fi"]);
    w.pop_indent();
    w.emit("}");
}

// Perl: Providers.pm::process_providers (enable_provider / disable_provider)
fn enable_disable_provider(ctx: &Ctx, rs: &RuleSet, w: &mut Writer) {
    let f = ctx.family.number();
    w.emit("\n#\n# Enable an optional provider\n#\nenable_provider() {\n    g_interface=$1;\n\n    case $g_interface in");
    w.push_indent();
    w.push_indent();
    for name in &rs.prov.order {
        let p = &rs.prov.table[name];
        if !p.optional {
            continue;
        }
        if p.shared || p.physical == *name {
            w.emit(&format!("{})", name));
        } else {
            w.emit(&format!("{}|{})", p.physical, name));
        }
        if p.pseudo {
            w.emit_all(&[&format!("    if [ ! -f ${{VARDIR}}/undo_{}_routing ]; then", name), &format!("        start_interface_{}", name)]);
        } else if p.persistent {
            w.emit_all(&[&format!("    if [ -f ${{VARDIR}}/{}_disabled ]; then", p.physical), &format!("        start_provider_{}", name)]);
        } else {
            w.emit_all(&[&format!("    if [ -z \"`$IP -{} route ls table {}`\" ]; then", f, p.number), &format!("        start_provider_{}", name)]);
        }
        w.emit_all(&["    elif [ -z \"$2\" ]; then", &format!("        startup_error \"Interface {} is already enabled\"", p.physical), "    fi", "    ;;"]);
    }
    w.pop_indent();
    w.pop_indent();
    w.emit("        *)\n            startup_error \"$g_interface is not an optional provider or interface\"\n            ;;\n    esac\n}\n\n#\n# Disable an optional provider\n#\ndisable_provider() {\n    g_interface=$1;\n\n    case $g_interface in");
    w.push_indent();
    w.push_indent();
    for name in &rs.prov.order {
        let p = &rs.prov.table[name];
        if !p.optional {
            continue;
        }
        if *name == p.physical {
            w.emit(&format!("{})", name));
        } else {
            w.emit(&format!("{}|{})", p.physical, name));
        }
        if p.pseudo {
            w.emit(&format!("    if [ -f ${{VARDIR}}/undo_{}_routing ]; then", name));
        } else if p.persistent {
            w.emit(&format!("    if [ ! -f ${{VARDIR}}/{}_disabled ]; then", p.physical));
        } else {
            w.emit(&format!("    if [ -n \"`$IP -{} route ls table {}`\" ]; then", f, p.number));
        }
        w.emit_all(&[
            &format!("        stop_{}_{}", p.what, name),
            "    elif [ -z \"$2\" ]; then",
            &format!("        startup_error \"Interface {} is already disabled\"", p.physical),
            "    else",
            &format!("        echo 1 > ${{VARDIR}}/{}.status", p.physical),
            "    fi",
            "    ;;",
        ]);
    }
    w.pop_indent();
    w.pop_indent();
    w.emit("        *)\n            startup_error \"$g_interface is not an optional provider interface\"\n            ;;\n    esac\n}\n");
}

/// `case $interface in <provider>) interface=<physical>` in detect_configuration.
// Perl: Providers.pm::map_provider_to_interface
pub fn map_provider_to_interface(rs: &RuleSet, w: &mut Writer) {
    let mut have = false;
    for name in &rs.prov.order {
        let p = &rs.prov.table[name];
        if !p.optional {
            continue;
        }
        if !have {
            have = true;
            w.emit_all(&["if [ -n \"$interface\" ]; then", "    case $interface in"]);
            w.push_indent();
            w.push_indent();
        }
        w.emit_all(&[&format!("{})", p.name), &format!("    interface={}", p.physical), "    ;;"]);
    }
    if have {
        w.pop_indent();
        w.pop_indent();
        w.emit_all(&["    esac", "fi\n"]);
    }
}

// Perl: Providers.pm::setup_null_routing
/// The null routes of NULL_ROUTE_RFC1918; the routes file warned about
/// the networks it routes in the main table.
fn setup_null_routing(ctx: &Ctx, rs: &RuleSet, w: &mut Writer) {
    let t = &ctx.cfg.conf.null_route_rfc1918;
    w.save_progress_message("Null Routing the RFC 1918 subnets");
    w.emit("> ${VARDIR}/undo_rfc1918_routing\n");
    for n in RFC1918 {
        if !rs.prov.table["main"].routedests.contains(n) {
            w.emit_all(&[
                &format!("if ! $IP -4 route ls | grep -q '^{}.* dev '; then", n),
                &format!("    run_ip route replace {} {}", t, n),
                &format!("    echo \"$IP -4 route del {} {} > /dev/null 2>&1\" >> ${{VARDIR}}/undo_rfc1918_routing", t, n),
                "fi\n",
            ]);
        }
    }
}

// Perl: Providers.pm::start_providers
fn start_providers(ctx: &Ctx, rs: &RuleSet, w: &mut Writer) {
    w.emit_all(&["#", "# Undo any changes made since the last time that we [re]started -- this will not restore the default route", "#", "undo_routing"]);
    if !ctx.cfg.conf.keep_rt_tables {
        w.emit_all(&[
            "\n#\n# Update the routing table database\n#",
            "if ! [ -d /etc/iproute2 ] ; then",
            "    mkdir /etc/iproute2 2> /dev/null",
            "fi",
            "",
            "if ! [ -f /etc/iproute2/rt_tables ]; then",
            "    cp /usr/share/iproute2/rt_tables /etc/iproute2/ 2> /dev/null",
            "    chmod 644 /etc/iproute2/rt_tables 2> /dev/null",
            "fi",
            "",
            "if [ -w /etc/iproute2/rt_tables ]; then",
            "    cat > /etc/iproute2/rt_tables <<EOF",
        ]);
        let dflt = if ctx.cfg.conf.use_default_rt { format!("{}\tdefault\n{}\tbalance", DEFAULT_TABLE, BALANCE_TABLE) } else { format!("{}\tdefault", DEFAULT_TABLE) };
        w.emit_unindented(&["#".to_string(), "# reserved values".into(), "#".into(), format!("{}\tlocal", LOCAL_TABLE), format!("{}\tmain", MAIN_TABLE), dflt, "0\tunspec".into(), "#".into(), "# local".into(), "#".into()].join("\n"));
        for n in &rs.prov.order {
            let p = &rs.prov.table[n];
            if !p.pseudo {
                w.emit_unindented(&format!("{}\t{}", p.number, n));
            }
        }
        w.emit_unindented("EOF");
        w.emit_all(&["else", "    error_message \"WARNING: /etc/iproute2/rt_tables is missing or is not writeable\"", "fi\n"]);
    }
    w.emit_all(&[
        "#",
        "# Capture the default route(s) if we don't have it (them) already.",
        "#",
        &format!("[ -f ${{VARDIR}}/default_route ] || $IP -{} route list | save_default_route > ${{VARDIR}}/default_route", ctx.family.number()),
    ]);
    w.save_progress_message("Adding Providers...");
    w.emit_all(&["DEFAULT_ROUTE=", "FALLBACK_ROUTE=", ""]);
    for p in ["main", "default"] {
        standard_routes(ctx, rs, w, p);
    }
}

fn standard_routes(ctx: &Ctx, rs: &RuleSet, w: &mut Writer, p: &str) {
    w.emit("");
    w.emit(&format!("> ${{VARDIR}}/undo_{}_routing ", p));
    w.emit("");
    routes(ctx, w, &rs.prov.table[p]);
    w.emit("");
    rules(ctx, w, &rs.prov.table[p]);
}

// Perl: Providers.pm::finish_providers
fn finish_providers(ctx: &Ctx, rs: &RuleSet, w: &mut Writer) {
    let f = ctx.family.number();
    let main = rs.prov.table["main"].id.clone();
    let mut table = main.clone();
    let balance = rs.prov.table["balance"].id.clone();
    let default = rs.prov.table["default"].id.clone();
    let allip = allip(ctx.family);
    let udrt = ctx.cfg.conf.use_default_rt;
    if udrt {
        w.emit_all(&[
            &format!("run_ip rule add from {} table {} pref 999", allip, main),
            &format!("run_ip rule add from {} table {} pref 32765", allip, balance),
            &format!("$IP -{} rule del from {} table {} pref 32766", f, allip, main),
            &format!("echo \"$IP -{} rule add from {} table {} pref 32766 > /dev/null 2>&1\" >> ${{VARDIR}}/undo_main_routing", f, allip, main),
            &format!("echo \"$IP -{} rule del from {} table {} pref 999 > /dev/null 2>&1\" >> ${{VARDIR}}/undo_main_routing", f, allip, main),
            &format!("echo \"$IP -{} rule del from {} table {} pref 32765 > /dev/null 2>&1\" >> ${{VARDIR}}/undo_balance_routing", f, allip, balance),
            "",
        ]);
        table = balance.clone();
    }
    if rs.prov.balancing {
        w.emit("if [ -n \"$DEFAULT_ROUTE\" ]; then");
        if ctx.family == Family::Ipv4 {
            w.emit(&format!("    run_ip route replace default scope global table {} $DEFAULT_ROUTE", table));
        } else {
            w.emit_all(&[
                "    if echo $DEFAULT_ROUTE | grep -q 'nexthop.+nexthop'; then",
                &format!("        while qt $IP -6 route delete default table {}; do true; done", table),
                &format!("        run_ip route add default scope global table {} $DEFAULT_ROUTE", table),
                "    else",
                &format!("        run_ip route replace default scope global table {} $DEFAULT_ROUTE", table),
                "    fi",
                "",
            ]);
        }
        if udrt {
            w.emit_all(&["", &format!("    while qt $IP -{} route del default table {}; do", f, main), "        true", "    done", ""]);
        }
        w.emit_all(&[
            "    progress_message \"Default route '$(echo $DEFAULT_ROUTE | sed 's/$\\s*//')' Added\"",
            "else",
            "    error_message \"WARNING: No Default route added (all 'balance' providers are down)\"",
        ]);
        if ctx.cfg.conf.restore_default_route {
            w.emit(&format!("    [ -z \"${{FALLBACK_ROUTE}}${{g_fallback}}\" ] && restore_default_route {} && error_message \"NOTICE: Default route restored\"", ctx.cfg.conf.text(Opt::UseDefaultRt)));
        } else {
            w.emit(&format!("    qt $IP -{} route del default table {} && error_message \"WARNING: Default route deleted from table {}\"", f, table, table));
        }
        w.emit_all(&["fi", ""]);
    } else {
        if (rs.prov.fallback || !rs.prov.load_providers.is_empty()) && udrt {
            w.emit_all(&["#", "# Delete any default routes in the 'main' table", "#", &format!("while qt $IP -{} route del default table {}; do", f, main), "    true", "done", ""]);
        } else {
            w.emit_all(&[
                "#",
                "# We don't have any 'balance'. 'load='  or 'fallback=' providers so we restore any default route that we've saved",
                "#",
                &format!("restore_default_route {}", ctx.cfg.conf.text(Opt::UseDefaultRt)),
                "",
            ]);
        }
        w.emit_all(&["#", "# Delete any default routes with metric 0 in the 'balance' table", "#", &format!("while qt $IP -{} route del default table {}; do", f, balance), "    true", "done", ""]);
    }
    if rs.prov.fallback {
        w.emit("if [ -n \"$FALLBACK_ROUTE\" ]; then");
        if ctx.family == Family::Ipv4 {
            w.emit(&format!("    run_ip route replace default scope global table {} $FALLBACK_ROUTE", default));
        } else {
            w.emit(&format!("    while qt $IP -6 route delete default table {}; do true; done", default));
            w.emit(&format!("    run_ip route add default scope global table {} $FALLBACK_ROUTE", default));
        }
        w.emit_all(&[
            "    progress_message \"Fallback route '$(echo $FALLBACK_ROUTE | sed 's/$\\s*//')' Added\"",
            "else",
            "    #",
            "    # We don't have any 'fallback' providers so we delete any default routes in the default table",
            "    #",
            &format!("    delete_default_routes {}", default),
            "fi",
            "",
        ]);
    } else if udrt {
        w.emit_all(&["#", "# No balanced fallback routes - delete any routes with metric 0 from the 'default' table", "#", &format!("delete_default_routes {}", default), ""]);
    }
}
/// `distribute_load` call for `load=` providers.
// Perl: Providers.pm::setup_load_distribution
pub fn setup_load_distribution(rs: &RuleSet, w: &mut Writer) {
    if !rs.prov.load_providers.is_empty() {
        w.emit_all(&["", &format!("distribute_load {} {}", perl_num(rs.prov.maxload), rs.prov.load_providers.join(" ")), ""]);
    }
}

/// One optional interface while `handle_optional_interfaces` writes its
/// test.
struct UsableIface<'a> {
    interface: &'a str,
    physical: String,
    /// The upper-case base of the `SW_<BASE>_IS_USABLE` variable.
    base: String,
    /// Some optional interface has a wildcard name (the tests are the
    /// branches of a `case` in a loop over the interfaces).
    wildcards: bool,
    /// REQUIRE_INTERFACE=Yes.
    require: bool,
}

/// Set the `SW_<IF>_IS_USABLE` variables of the optional interfaces. Returns true
/// if anything was emitted.
// Perl: Providers.pm::handle_optional_interfaces
pub fn handle_optional_interfaces(ctx: &mut Ctx, rs: &RuleSet, w: &mut Writer) -> Result<bool> {
    let (interfaces, wildcards) = optional_interfaces(ctx, rs);
    if interfaces.is_empty() {
        return Ok(false);
    }
    let require = ctx.cfg.conf.require_interface;
    if require {
        w.emit_all(&["HAVE_INTERFACE=", ""]);
    }
    for i in &interfaces {
        let phys = ctx.zones.get_physical(i)?;
        let base = ctx.var_bases.var_base(&phys).to_ascii_uppercase();
        w.emit(&format!("SW_{}_IS_USABLE=", base));
    }
    if wildcards {
        w.emit_all(&["", "for interface in $(find_all_interfaces1); do"]);
        w.push_indent();
        w.emit("case \"$interface\" in");
        w.push_indent();
    } else {
        w.emit("");
    }
    for interface in &interfaces {
        let physical = ctx.zones.get_physical(interface)?;
        let base = ctx.var_bases.var_base(&physical).to_ascii_uppercase();
        let u = UsableIface { interface, physical, base, wildcards, require };
        if let Some(provider) = rs.prov.provider_interfaces.get(interface).cloned() {
            emit_provider_usable(ctx, rs, w, &u, &provider)?;
        } else {
            emit_interface_usable(ctx, rs, w, &u);
        }
    }
    if wildcards {
        w.emit_all(&["*)", "    ;;"]);
        w.pop_indent();
        w.emit("esac");
        w.pop_indent();
        w.emit("done");
    }
    if require {
        w.emit_all(&["", "if [ -z \"$HAVE_INTERFACE\" ]; then", "    case \"$COMMAND\" in", "        start|reload|restore)"]);
        w.emit(if ctx.family == Family::Ipv4 { "            if shorewall_is_started; then" } else { "            if shorewall6_is_started; then" });
        w.emit_all(&[
            "                fatal_error \"No network interface available\"",
            "            else",
            "                startup_error \"No network interface available\"",
            "            fi",
            "            ;;",
            "    esac",
            "fi",
        ]);
    }
    Ok(true)
}

/// The optional interfaces: those of optional providers, then the other
/// optional interfaces; and whether any of them has a wildcard name.
fn optional_interfaces(ctx: &Ctx, rs: &RuleSet) -> (Vec<String>, bool) {
    let mut interfaces: Vec<String> = Vec::new();
    let mut wildcards = false;
    for name in &rs.prov.order {
        let p = &rs.prov.table[name];
        if p.optional {
            interfaces.push(p.interface.clone());
            wildcards |= p.wildcard;
        }
    }
    for n in ctx.zones.all_real_interfaces() {
        let Some(i) = ctx.zones.interfaces.get(&n) else { continue };
        if rs.prov.iface_optional(i) && !rs.prov.provider_interfaces.contains_key(&n) {
            interfaces.push(n.clone());
            wildcards |= i.wildcard;
        }
    }
    (interfaces, wildcards)
}

/// The usable test of a provider's (or pseudo-provider's) interface, and
/// the checks of its saved address and gateway.
fn emit_provider_usable(ctx: &mut Ctx, rs: &RuleSet, w: &mut Writer, u: &UsableIface, provider: &str) -> Result<()> {
    let UsableIface { interface, ref physical, ref base, wildcards, require } = *u;
    let p = rs.prov.table[provider].clone();
    let iref = ctx.zones.find_interface(interface)?;
    if wildcards {
        w.emit(&format!("{})", physical));
        w.push_indent();
    }
    w.emit(&format!("if [ -z \"$interface\" -o \"$interface\" = \"{}\" ]; then", physical));
    w.push_indent();
    if p.gatewaycase == "detect" {
        w.emit(&format!("if interface_is_usable {} && [ -n \"{}\" ]; then", physical, p.gateway));
    } else {
        w.emit(&format!("if interface_is_usable {}; then", physical));
    }
    if require {
        w.emit("    HAVE_INTERFACE=Yes");
    }
    w.emit(&format!("    SW_{}_IS_USABLE=Yes", base));
    if iref.wildcard {
        w.emit(&format!("    SW_{}_IS_USABLE=Yes", iref.base.to_ascii_uppercase()));
    }
    w.emit("fi");
    if rs.rt.used_address_variable(&ctx.zones, interface) {
        // the ruleset recorded it (Perl: get_interface_address)
        let variable = crate::rtvars::interface_address_ref(&ctx.zones, interface);
        w.emit_all(&[
            "",
            &format!("if [ -f ${{VARDIR}}/{}.address ]; then", physical),
            &format!("    if [ $(cat ${{VARDIR}}/{}.address) != {} ]; then", physical, variable),
            "        g_forcereload=Yes",
            "    fi",
            "fi",
        ]);
    }
    if rs.rt.used_gateway_variable(&ctx.zones, interface) {
        // the ruleset recorded it (Perl: get_interface_gateway)
        let variable = crate::rtvars::interface_gateway(&ctx.zones, &rs.prov, ctx.family, interface, false).map_err(|m| ctx.err(crate::diag::ErrorKind::InvalidValue, m))?;
        w.emit_all(&[
            "",
            &format!("if [ -f ${{VARDIR}}/{}.gateway ]; then", physical),
            &format!("    if [ $(cat ${{VARDIR}}/{}.gateway) != \"{}\" ]; then", physical, variable),
            "        g_forcereload=Yes",
            "    fi",
            "fi",
        ]);
    }
    w.pop_indent();
    w.emit("fi\n");
    if wildcards {
        w.emit(";;");
        w.pop_indent();
    }
    Ok(())
}

/// The usable test of an optional interface that is not a provider's.
fn emit_interface_usable(ctx: &Ctx, rs: &RuleSet, w: &mut Writer, u: &UsableIface) {
    let UsableIface { interface, ref physical, ref base, wildcards, require } = *u;
    let mut case = physical.clone();
    let wild = case.ends_with('+');
    if wild {
        case.pop();
        case.push('*');
    }
    // Perl: interface_address( $interface ) -- by the name in the list
    let variable = format!("sw_{}_address", crate::rtvars::rt_base(&ctx.zones, interface)).to_ascii_uppercase();
    if wildcards {
        w.emit(&format!("{})", case));
        w.push_indent();
        if wild {
            w.emit(&format!("if [ -z \"$SW_{}_IS_USABLE\" ]; then", base));
            w.push_indent();
            w.emit("if interface_is_usable $interface; then");
        } else {
            w.emit(&format!("if interface_is_usable {}; then", physical));
        }
    } else {
        w.emit(&format!("if interface_is_usable {}; then", physical));
    }
    if require {
        w.emit("    HAVE_INTERFACE=Yes");
    }
    w.emit_all(&[&format!("    SW_{}_IS_USABLE=Yes", base), "fi"]);
    if rs.rt.used_address_variable(&ctx.zones, interface) {
        w.emit_all(&[
            "",
            &format!("if [ -f ${{VARDIR}}/{}.address ]; then", physical),
            &format!("    if [ $(cat ${{VARDIR}}/{}.address) != ${} ]; then", physical, variable),
            "        g_forcereload=Yes",
            "    fi",
            "fi",
        ]);
    }
    if wildcards {
        if wild {
            w.pop_indent();
            w.emit("fi");
        }
        w.emit(";;");
        w.pop_indent();
    }
}

/// The `updown` case for optional non-shared providers (and pseudo-providers).
// Perl: Providers.pm::compile_updown (nonshared providers)
pub fn updown_providers(ctx: &Ctx, rs: &RuleSet, w: &mut Writer) {
    let mut tables: Vec<&String> = rs.prov.provider_interfaces.values().collect();
    if ctx.cfg.opts.test {
        tables.sort();
    }
    let nonshared: Vec<&String> = tables.into_iter().filter(|t| rs.prov.table[*t].optional).collect();
    if nonshared.is_empty() {
        return;
    }
    let ifs: Vec<&str> = nonshared.iter().map(|t| rs.prov.table[*t].physical.as_str()).collect();
    w.emit(&format!("{})", ifs.join("|")));
    w.push_indent();
    w.emit_all(&[
        "if [ \"$state\" = started ]; then",
        "    if [ \"$COMMAND\" = up ]; then",
        "        progress_message3 \"Attempting enable on interface $1\"",
        "        COMMAND=enable",
        "        detect_configuration $1",
        "        enable_provider $1",
        "    else",
        "        progress_message3 \"Attempting disable on interface $1\"",
        "        COMMAND=disable",
        "        detect_configuration $1",
        "        disable_provider $1",
        "    fi",
        "elif [ \"$COMMAND\" = up ]; then",
        "    echo 0 > ${VARDIR}/${1}.status",
        "    COMMAND=start",
        "    progress_message3 \"$g_product attempting start\"",
        "    detect_configuration",
        "    define_firewall",
        "else",
        "    progress_message3 \"$COMMAND on interface $1 ignored\"",
        "fi",
        ";;",
    ]);
    w.pop_indent();
}

/// The `updown` case for optional interfaces that are not provider interfaces.
// Perl: Providers.pm::compile_updown (optional interfaces)
pub fn updown_optional_plain(ctx: &Ctx, rs: &RuleSet, w: &mut Writer) -> Result<()> {
    let optional = rs.prov.optional_interfaces(&ctx.zones);
    let mut ifs = Vec::new();
    for i in optional.iter().filter(|i| !rs.prov.provider_interfaces.contains_key(*i)) {
        ifs.push(ctx.zones.get_physical(i)?);
    }
    if ifs.is_empty() {
        return Ok(());
    }
    let mut list = ifs.join("|");
    let wild = list.contains('+');
    list = list.replace('+', "*");
    if wild || ifs.len() > 1 {
        w.emit_all(&[&format!("{})", list), "    if [ \"$COMMAND\" = up ]; then", "        echo 0 > ${VARDIR}/${1}.state", "    else", "        echo 1 > ${VARDIR}/${1}.state", "    fi"]);
    } else {
        w.emit_all(&[
            &format!("{})", list),
            "    if [ \"$COMMAND\" = up ]; then",
            &format!("        echo 0 > ${{VARDIR}}/{}.state", list),
            "    else",
            &format!("        echo 1 > ${{VARDIR}}/{}.state", list),
            "    fi",
        ]);
    }
    w.emit_all(&[
        "",
        "    if [ \"$state\" = started ]; then",
        "        COMMAND=reload",
        "        progress_message3 \"$g_product attempting reload\"",
        "        detect_configuration",
        "        define_firewall",
        "    elif [ \"$state\" = stopped ]; then",
        "        COMMAND=start",
        "        progress_message3 \"$g_product attempting start\"",
        "        detect_configuration",
        "        define_firewall",
        "    else",
        "        progress_message3 \"$COMMAND on interface $1 ignored\"",
        "    fi",
        "    ;;",
    ]);
    Ok(())
}

