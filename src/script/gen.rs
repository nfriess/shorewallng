// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
// Modified for shorewallng since 2026.
//! The functions that write each part of the compiled script.

use crate::config::values::{RouteFilter, TriValue};
use crate::config::conf::Opt;
use crate::config::capabilities::Cap;
use crate::diag::ErrorKind;
use super::quote::{dq_literal, param_default, shell_word, sq_inner};
use super::writer::Writer;
use crate::chains::heredoc::{Load, Sink};
use crate::chains::{Chains, Jump, Match, Table};
use crate::chains::emit::matches_text;
use crate::config::reader::ReadOpts;
use crate::context::Ctx;
use crate::ruleset::{RuleBuilder, RuleSet};
use crate::diag::{Error, Result};
use crate::family::Family;
use crate::providers::emit as providers;
use crate::zones::ZoneType;
use crate::backend::nftables::script as nft;

// The shell runtime is built into the binary and not installed, so the
// script names these files without a path.
const LIB_RUNTIME: &str = include_str!("../../share/runtime/lib.runtime");
const LIB_COMMON: &str = include_str!("../../share/runtime/lib.common");
const PROG_FOOTER: &str = include_str!("../../share/runtime/prog.footer");

/// Does the script load the ruleset with nft (BACKEND=nftables)? Its
/// back-end parts are written by [`nft`]; everything else is shared.
fn nftables(ctx: &Ctx) -> bool {
    ctx.cfg.conf.backend == crate::config::values::Backend::Nftables
}


fn in_hex(v: u64) -> String {
    format!("0x{:x}", v)
}

/// A generated script: its text, and where its copied lines came from.
#[derive(Debug)]
pub struct Script {
    pub text: String,
    pub origins: Vec<super::writer::Origin>,
}

/// Generate the complete script text.
pub fn generate_script(ctx: &mut Ctx, rs: &RuleSet) -> Result<String> {
    Ok(generate(ctx, rs)?.text)
}

/// Generate the complete script, with the origins of its copied lines. An
/// error without a location gets the position of the line being processed
/// (`proxyarp`, `stoppedrules`, ...).
pub fn generate(ctx: &mut Ctx, rs: &RuleSet) -> Result<Script> {
    let r = script(ctx, rs);
    r.map_err(|e| ctx.locate(e))
}

fn script(ctx: &mut Ctx, rs: &RuleSet) -> Result<Script> {
    let mut w = Writer::new();
    let ipv4 = ctx.family == Family::Ipv4;
    script_head(ctx, &mut w)?;
    let proxyarp = setup_common_rules(ctx, rs, &mut w)?;
    // the device and provider functions are written here; setup_providers
    // and setup_tc are then wrapped in a function of their own
    crate::tc::emit::functions(&mut w, &rs.tc);
    providers::functions(ctx, rs, &mut w);
    w.emit("\n#\n# Setup routing and traffic shaping\n#\nsetup_routing_and_traffic_shaping() {");
    providers::routing(ctx, rs, &mut w);
    crate::tc::emit::setup(ctx, rs, &mut w)?;
    w.emit("}\n");
    script_initialize(ctx, rs, &mut w)?;
    script_define_firewall(ctx, rs, &mut w, &proxyarp)?;
    compile_stop_firewall(ctx, rs, &mut w)?;
    compile_updown(ctx, rs, &mut w)?;
    if !ctx.cfg.opts.test {
        compile_info_command(ctx, &mut w);
    }
    if nftables(ctx) {
        w.copy(&crate::backend::nftables::script::prog_footer(PROG_FOOTER), ipv4)?;
    } else {
        w.copy(PROG_FOOTER, ipv4)?;
    }
    let mut script = Script { text: w.out, origins: w.origins };
    record_environment(ctx, &mut script);
    Ok(script)
}

/// Put what the compile read from the environment into the header, after
/// the "Compiled firewall script" line, for AUTOMAKE
/// ([`crate::config::environment`]). Done last, once every file has been
/// read; nothing is added when the compile read no environment variable
/// and ran no shell code.
fn record_environment(ctx: &Ctx, script: &mut Script) {
    let Some(line) = ctx.vars.environment().record().header_line() else { return };
    let mut at = 0;
    for _ in 0..3 {
        match script.text[at..].find('\n') {
            Some(i) => at += i + 1,
            None => return,
        }
    }
    script.text.insert_str(at, &format!("{}\n", line));
    for o in script.origins.iter_mut().filter(|o| o.line > 3) {
        o.line += 1;
    }
}

fn script_head(ctx: &mut Ctx, w: &mut Writer) -> Result<()> {
    let ipv4 = ctx.family == Family::Ipv4;
    let shell = ctx.cfg.conf.shorewallng_shell.clone();
    let generated = if ctx.cfg.opts.test { String::new() } else { format!(" {} - {}", crate::VERSION, ctx.compiletime) };
    // a script of the nftables back end says so, after that line
    let backend = if nftables(ctx) { format!("\n{}", crate::backend::NFTABLES_HEADER) } else { String::new() };
    w.emit(&format!("#!{}\n#\n# {}{}{}\n#", shell, crate::compiler::SCRIPT_HEADER, generated, backend));
    w.copy(LIB_RUNTIME, ipv4)?;
    w.copy_runtime_file(LIB_COMMON, "lib.common", ipv4)?;
    if nftables(ctx) {
        w.copy_runtime_file(crate::backend::nftables::LIB_NFTABLES, "lib.nftables", ipv4)?;
    }
    let private = ctx.cfg.config_path.find_file("lib.private");
    if private.is_file() {
        let text = std::fs::read_to_string(&private).map_err(|e| Error::io(private.display().to_string(), e))?;
        w.copy_runtime_file(&text, &private.display().to_string(), ipv4)?;
    }
    w.emit("################################################################################\n# Functions to execute the various user exits (extension scripts)\n################################################################################\n");
    for exit in ["init", "start", "tcclear", "started", "stop", "stopped", "clear", "restored", "enabled", "disabled", "isusable", "findgw"] {
        w.emit(&format!("\nrun_{}_exit() {{", exit));
        w.push_indent();
        let nomsg = exit == "isusable" || exit == "findgw";
        if !append_file(ctx, w, exit, nomsg)? {
            w.emit("true");
        }
        w.pop_indent();
        w.emit("}");
    }
    w.emit("################################################################################\n# End user exit functions\n################################################################################\n");
    Ok(())
}

/// Copy a user exit into the script. Returns true if something was written that
/// makes the function non-empty.
pub(crate) fn append_file(ctx: &Ctx, w: &mut Writer, file: &str, nomsg: bool) -> Result<bool> {
    let path = ctx.cfg.config_path.find_file(file);
    if path.starts_with(ctx.cfg.paths.sharedir()) || !path.is_file() {
        return Ok(false);
    }
    let text = std::fs::read_to_string(&path).map_err(|e| Error::io(path.display().to_string(), e))?;
    let ipv4 = ctx.family == Family::Ipv4;
    // INCLUDE in a user exit (files are found through CONFIG_PATH)
    let include = |name: &str| -> Result<Option<(String, String)>> {
        let f = ctx.cfg.config_path.find_file(name);
        if !f.is_file() {
            return Err(Error::config(crate::diag::ErrorKind::File, format!("INCLUDE file {} not found", f.display()), None));
        }
        let t = std::fs::read_to_string(&f).map_err(|e| Error::io(f.display().to_string(), e))?;
        Ok(if t.is_empty() { None } else { Some((f.display().to_string(), t)) })
    };
    let name = path.display().to_string();
    if nomsg {
        w.copy_user_exit_with(&text, &name, ipv4, &include)
    } else {
        w.save_progress_message(&format!("Processing {} ...", shell_word(&name)));
        w.copy_user_exit_with(&text, &name, ipv4, &include)?;
        Ok(true)
    }
}

fn doing(_ctx: &Ctx) -> &'static str {
    "Compiling"
}

/// Returns the proxyarp/proxyndp entries for `${VARDIR}/proxyarp`.
fn setup_common_rules(ctx: &mut Ctx, rs: &RuleSet, w: &mut Writer) -> Result<Vec<String>> {
    w.emit("\n#\n# Setup Common Rules (/proc)\n#\nsetup_common_rules() {");
    w.push_indent();
    if ctx.family == Family::Ipv4 {
        setup_route_filtering(ctx, rs, w)?;
        setup_martian_logging(ctx, rs, w)?;
    }
    setup_source_routing(ctx, rs, w)?;
    if !ctx.cfg.conf.log_backend.is_empty() {
        setup_log_backend(ctx, w);
    }
    let proxyarp = setup_proxy_arp(ctx, rs, w)?;
    w.emit("#\n# Disable automatic helper association on kernel 3.5.0 and later\n#");
    w.emit_all(&[
        "if [ -f /proc/sys/net/netfilter/nf_conntrack_helper ]; then",
        "    progress_message \"Disabling Kernel Automatic Helper Association\"",
        "    echo 0 > /proc/sys/net/netfilter/nf_conntrack_helper",
        "fi",
        "",
    ]);
    if ctx.family == Family::Ipv6 {
        setup_accept_ra(ctx, rs, w)?;
    }
    w.emit("return 0");
    w.pop_indent();
    w.emit("}");
    Ok(proxyarp)
}

/// Returns the entries for `${VARDIR}/proxyarp` (`address interface external haveroute`).
fn setup_proxy_arp(ctx: &mut Ctx, rs: &RuleSet, w: &mut Writer) -> Result<Vec<String>> {
    let v4 = ctx.family == Family::Ipv4;
    let proto = if v4 { "arp" } else { "ndp" };
    let file_opt = format!("proxy{}", proto);
    let proc_file = format!("proxy_{}", proto);
    let fam = ctx.family.number();
    let interfaces = ctx.zones.find_interfaces_by_option(&file_opt, false);
    let have_file = ctx.open_file(&file_opt, 1, true, false, 1)?;
    let mut entries = Vec::new();
    if interfaces.is_empty() && !have_file {
        return Ok(entries);
    }
    w.save_progress_message(&format!("Setting up Proxy {}...", proto.to_uppercase()));
    let mut set: Vec<String> = Vec::new();
    let mut reset: Vec<String> = Vec::new();
    let mut first = true;
    // the loop ends when the file (if any) is exhausted
    while let Some(l) = if have_file { ctx.read_line(ReadOpts::NORMAL_READ)? } else { None } {
        // a line of the file; a column is `None` when omitted or `-`
        let [address, interface, external, haveroute, persistent] = crate::config::columns::split_line(&l.text, &format!("{}file ", file_opt), &["address", "interface", "external", "haveroute", "persistent"], &Default::default())?.take();
        if first {
            let d = doing(ctx);
            ctx.diag.progress2(&format!("{} {}...", d, file_opt));
            first = false;
        }
        // ADDRESS and INTERFACE go into the script and the proxyarp file as
        // written, `-` when not given
        let address = address.unwrap_or_else(|| "-".into());
        let Some(external) = external else {
            return Err(ctx.err(ErrorKind::Missing, "EXTERNAL must be specified"));
        };
        ctx.check_interface_name(&external)?;
        if ctx.zones.known_interface(&external).is_none() {
            return Err(ctx.err(ErrorKind::Undefined, format!("Unknown interface ({})", external)));
        }
        if external.ends_with('+') {
            return Err(ctx.err(ErrorKind::InvalidValue, format!("Wildcard interface ({}) not allowed", external)));
        }
        if !set.contains(&external) && !reset.contains(&external) {
            reset.push(external.clone());
        }
        let extphy = ctx.zones.get_physical(&external)?;
        let mut physical = "-".to_string();
        if let Some(interface) = &interface {
            ctx.check_interface_name(interface)?;
            if ctx.zones.known_interface(interface).is_none() {
                return Err(ctx.err(ErrorKind::Undefined, format!("Unknown interface ({})", interface)));
            }
            if interface.ends_with('+') {
                return Err(ctx.err(ErrorKind::InvalidValue, format!("Wildcard interface ({}) not allowed", interface)));
            }
            physical = ctx.zones.get_physical(interface)?;
            if !set.contains(interface) {
                set.push(interface.clone());
            }
        }
        // one proxyarp entry
        let yesno = |v: Option<String>, what: &str| -> Result<bool> {
            let Some(v) = v else { return Ok(false) };
            if v.eq_ignore_ascii_case("no") {
                Ok(false)
            } else if v.eq_ignore_ascii_case("yes") {
                Ok(true)
            } else {
                Err(ctx.err(ErrorKind::InvalidValue, format!("Invalid value ({}) for {}", v, what)))
            }
        };
        let haveroute = yesno(haveroute, "HAVEROUTE")?;
        let mut hr = if haveroute { "yes" } else { "" };
        let persistent = yesno(persistent, "PERSISTENT")?;
        if !haveroute && interface.is_none() {
            return Err(ctx.err(ErrorKind::Missing, "HAVEROUTE=No requires an INTERFACE"));
        }
        let interface = interface.unwrap_or_else(|| "-".into());
        if !haveroute {
            if v4 {
                w.emit(&format!("[ -n \"$g_noroutes\" ] || run_ip route replace {}/32 dev {}", address, physical));
            } else {
                w.emit_all(&["if [ -z \"$g_noroutes\" ]; then", &format!("    qt $IP -6 route del {}/128 dev {}", address, physical), &format!("    run_ip route add {}/128 dev {}", address, physical), "fi"]);
            }
            if persistent {
                hr = "1";
            }
        }
        let uproto = proto.to_uppercase();
        w.emit_all(&[&format!("run_ip neigh add proxy {} nud permanent dev {}", address, extphy), "", &format!("progress_message \"   Host {} connected to {} added to {} on {}\"\n", address, interface, uproto, extphy)]);
        entries.push(format!("{} {} {} {}", address, interface, external, hr));
    }
    w.emit("");
    reset.sort();
    set.sort();
    // every EXTERNAL interface is reset, also one that is set below
    for i in &reset {
        let p = ctx.zones.get_physical(i)?;
        w.emit_all(&[&format!("if [ -f /proc/sys/net/ipv{}/conf/{}/{} ]; then", fam, p, proc_file), &format!("    echo 0 > /proc/sys/net/ipv{}/conf/{}/{}", fam, p, proc_file)]);
        w.emit("fi\n");
    }
    for i in &set {
        let p = ctx.zones.get_physical(i)?;
        w.emit_all(&[&format!("if [ -f /proc/sys/net/ipv{}/conf/{}/{} ]; then", fam, p, proc_file), &format!("    echo 1 > /proc/sys/net/ipv{}/conf/{}/{}", fam, p, proc_file)]);
        if !optional(ctx, rs, i) {
            w.emit_all(&["else", &format!("    error_message \"    WARNING: Cannot set the '{}' option for interface {}\"", file_opt, p)]);
        }
        w.emit("fi\n");
    }
    for i in &interfaces {
        let value = ctx.zones.get_interface_option(i, &file_opt)?.unwrap_or(0);
        let p = ctx.zones.get_physical(i)?;
        w.emit_all(&[&format!("if [ -f /proc/sys/net/ipv{}/conf/{}/{} ] ; then", fam, p, proc_file), &format!("    echo {} > /proc/sys/net/ipv{}/conf/{}/{}", value, fam, p, proc_file)]);
        if !optional(ctx, rs, i) {
            w.emit_all(&["else", &format!("    error_message \"WARNING: Unable to set/reset the '{}' option on {}\"", file_opt, p)]);
        }
        w.emit("fi\n");
    }
    ctx.location = None;
    Ok(entries)
}

fn optional(ctx: &Ctx, rs: &RuleSet, i: &str) -> bool {
    ctx.zones.interfaces.get(i).is_some_and(|x| rs.prov.iface_optional(x))
}

/// One `if [ -f FILE ] ...` block.
fn proc_block(ctx: &Ctx, rs: &RuleSet, w: &mut Writer, file: &str, value: u32, warning: &str, iface: &str) {
    w.emit(&format!("if [ -f {} ]; then", file));
    w.emit(&format!("    echo {} > {}", value, file));
    if !optional(ctx, rs, iface) {
        w.emit("else");
        w.emit(&format!("    error_message \"{}\"", warning));
    }
    w.emit("fi\n");
}

fn setup_route_filtering(ctx: &mut Ctx, rs: &RuleSet, w: &mut Writer) -> Result<()> {
    let ifs = ctx.zones.find_interfaces_by_option("routefilter", false);
    let config = ctx.cfg.conf.route_filter.clone();
    if !ifs.is_empty() || config != RouteFilter::Tri(TriValue::Keep) {
        let d = doing(ctx);
        ctx.diag.progress2(&format!("{} Kernel Route Filtering...", d));
        w.save_progress_message("Setting up Route Filtering...");
        let mut val = String::new();
        if config != RouteFilter::Tri(TriValue::Keep) {
            val = match &config {
                RouteFilter::Tri(TriValue::On) => "1".into(),
                RouteFilter::Tri(_) => "0".into(),
                RouteFilter::Mode(m) => m.clone(),
            };
            w.emit_all(&["for file in /proc/sys/net/ipv4/conf/*; do", &format!("    [ -f $file/rp_filter ] && echo {} > $file/rp_filter", val), "done", ""]);
        }
        for i in &ifs {
            let v = ctx.zones.get_interface_option(i, "routefilter")?.unwrap_or(0);
            let phys = ctx.zones.get_physical(i)?;
            proc_block(ctx, rs, w, &format!("/proc/sys/net/ipv4/conf/{}/rp_filter", phys), v, &format!("WARNING: Cannot set route filtering on {}", phys), i);
        }
        if ctx.cfg.caps.number(Cap::Kernelversion) < 20631 {
            w.emit("echo 1 > /proc/sys/net/ipv4/conf/all/rp_filter");
        } else if !val.is_empty() {
            w.emit(&format!("echo {} > /proc/sys/net/ipv4/conf/all/rp_filter", val));
        }
        if !val.is_empty() {
            w.emit(&format!("echo {} > /proc/sys/net/ipv4/conf/default/rp_filter", val));
        }
        w.emit("[ -n \"$g_noroutes\" ] || $IP -4 route flush cache");
    }
    Ok(())
}

fn setup_martian_logging(ctx: &mut Ctx, rs: &RuleSet, w: &mut Writer) -> Result<()> {
    let ifs = ctx.zones.find_interfaces_by_option("logmartians", false);
    let config = ctx.cfg.conf.log_martians;
    if !ifs.is_empty() || config != TriValue::Keep {
        let d = doing(ctx);
        ctx.diag.progress2(&format!("{} Martian Logging...", d));
        w.save_progress_message("Setting up Martian Logging...");
        if config != TriValue::Keep {
            let val = if config == TriValue::On { 1 } else { 0 };
            w.emit_all(&["for file in /proc/sys/net/ipv4/conf/*; do", &format!("    [ -f $file/log_martians ] && echo {} > $file/log_martians", val), "done", ""]);
            if val == 1 {
                w.emit_all(&["echo 0 > /proc/sys/net/ipv4/conf/all/log_martians", ""]);
            }
        }
        for i in &ifs {
            let v = ctx.zones.get_interface_option(i, "logmartians")?.unwrap_or(0);
            let phys = ctx.zones.get_physical(i)?;
            proc_block(ctx, rs, w, &format!("/proc/sys/net/ipv4/conf/{}/log_martians", phys), v, &format!("WARNING: Cannot set Martian logging on {}", phys), i);
        }
    }
    Ok(())
}

fn setup_source_routing(ctx: &mut Ctx, rs: &RuleSet, w: &mut Writer) -> Result<()> {
    let ifs = ctx.zones.find_interfaces_by_option("sourceroute", false);
    if !ifs.is_empty() {
        let d = doing(ctx);
        ctx.diag.progress2(&format!("{} Accept Source Routing...", d));
        w.save_progress_message("Setting up Accept Source Routing...");
        let fam = ctx.family.number();
        for i in &ifs {
            let v = ctx.zones.get_interface_option(i, "sourceroute")?.unwrap_or(0);
            let phys = ctx.zones.get_physical(i)?;
            proc_block(ctx, rs, w, &format!("/proc/sys/net/ipv{}/conf/{}/accept_source_route", fam, phys), v, &format!("WARNING: Cannot set Accept Source Routing on {}", phys), i);
        }
    }
    Ok(())
}

fn setup_accept_ra(ctx: &mut Ctx, rs: &RuleSet, w: &mut Writer) -> Result<()> {
    let ifs = ctx.zones.find_interfaces_by_option("accept_ra", false);
    if !ifs.is_empty() {
        let d = doing(ctx);
        ctx.diag.progress2(&format!("{} Accept Routing Advertisements...", d));
        w.save_progress_message("Setting up Accept Routing Advertisements...");
        for i in &ifs {
            let v = ctx.zones.get_interface_option(i, "accept_ra")?.unwrap_or(0);
            let phys = ctx.zones.get_physical(i)?;
            proc_block(ctx, rs, w, &format!("/proc/sys/net/ipv6/conf/{}/accept_ra", phys), v, &format!("WARNING: Cannot set Accept Source Routing on {}", phys), i);
        }
    }
    Ok(())
}

fn setup_log_backend(ctx: &Ctx, w: &mut Writer) {
    let setting = ctx.cfg.conf.log_backend.clone();
    let ipv4 = ctx.family == Family::Ipv4;
    let file = format!("/proc/sys/net/netfilter/nf_log/{}", if ipv4 { 2 } else { 10 });
    w.emit_all(&["progress_message2 \"Setting up log backend\"", "", &format!("if [ -f {} ]; then", file)]);
    let lower = setting.to_ascii_lowercase();
    if lower.contains("ipt_log") || lower.contains("ip6t_log") {
        let alt = format!("nf_log_ipv{}", ctx.family.number());
        w.emit_all(&[
            &format!("    setting={}", setting),
            "",
            &format!("    fgrep -q {} /proc/net/netfilter/nf_log || setting={}", setting, alt),
            "",
            &format!("    if echo $setting > {}; then", file),
            "       progress_message \"Log Backend set to $setting\"",
            "   else",
            "       error_message \"WARNING: Unable to set log backend to $setting\"",
            "   fi",
            "else",
            &format!("    error_message 'WARNING: {} does not exist - log backend not set'", file),
            "fi\n",
        ]);
    } else {
        w.emit_all(&[
            &format!("    if echo {} > {}; then", setting, file),
            &format!("        progress_message 'Log Backend set to {}'", setting),
            "    else",
            &format!("        error_message 'WARNING: Unable to set log backend to {}'", setting),
            "    fi",
            "else",
            &format!("    error_message 'WARNING: {} does not exist - log backend not set'", file),
            "fi\n",
        ]);
    }
}

/// Emit `name="value"` lines for the options that are copied to the script.
fn propagateconfig(ctx: &Ctx, w: &mut Writer) {
    for o in [Opt::Modulesdir, Opt::Lockfile, Opt::Subsyslock, Opt::Restart] {
        w.emit_literal(&format!("{}={}", o, dq_literal(&ctx.cfg.conf.text(o))));
    }
}

fn set_chain_variables(ctx: &Ctx, w: &mut Writer) -> Result<()> {
    if nftables(ctx) {
        nft::chain_variables(ctx, w);
    } else if ctx.family == Family::Ipv4 {
        let iptables = ctx.cfg.conf.iptables.clone();
        let checkname = if !iptables.is_empty() {
            w.emit_literal(&format!("IPTABLES={}", dq_literal(&iptables)));
            w.emit("[ -x \"$IPTABLES\" ] || startup_error \"IPTABLES=$IPTABLES does not exist or is not executable\"");
            !iptables.contains('/')
        } else {
            w.emit("[ -z \"$IPTABLES\" ] && IPTABLES=$(mywhich iptables) # IPTABLES may be set in the environment");
            w.emit("[ -n \"$IPTABLES\" -a -x \"$IPTABLES\" ] || startup_error \"Can't find iptables executable\"");
            true
        };
        if checkname {
            w.emit_all(&["", "case $IPTABLES in", "    */*)", "        ;;", "    *)", "        IPTABLES=./$IPTABLES", "        ;;", "esac", "", "IP6TABLES=${IPTABLES%/*}/ip6tables"]);
        } else {
            let dir = &iptables[..iptables.rfind('/').unwrap_or(0)];
            w.emit_literal(&format!("IP6TABLES={}", shell_word(&format!("{}/ip6tables", dir))));
        }
        w.emit("IPTABLES_RESTORE=${IPTABLES}-restore");
        w.emit("[ -x \"$IPTABLES_RESTORE\" ] || startup_error \"$IPTABLES_RESTORE does not exist or is not executable\"");
        w.emit("g_tool=$IPTABLES");
    } else {
        let ip6tables = ctx.cfg.conf.ip6tables.clone();
        if !ip6tables.is_empty() {
            w.emit_literal(&format!("IP6TABLES={}", dq_literal(&ip6tables)));
            w.emit("[ -x \"$IP6TABLES\" ] || startup_error \"IP6TABLES=$IP6TABLES does not exist or is not executable\"");
        } else {
            w.emit("[ -z \"$IP6TABLES\" ] && IP6TABLES=$(mywhich ip6tables) # IP6TABLES may be set in the environment");
            w.emit("[ -n \"$IP6TABLES\" -a -x \"$IP6TABLES\" ] || startup_error \"Can't find ip6tables executable\"");
        }
        w.emit("IP6TABLES_RESTORE=${IP6TABLES}-restore");
        w.emit("[ -x \"$IP6TABLES_RESTORE\" ] || startup_error \"$IP6TABLES_RESTORE does not exist or is not executable\"");
        w.emit("g_tool=$IP6TABLES");
    }
    if !nftables(ctx) && ctx.cfg.caps.have(Cap::WaitOption) {
        w.emit("g_tool=\"$g_tool --wait\"");
    }
    // the nftables script does not use ipset (IPSET is ignored)
    let tools = [(Opt::Ip, &ctx.cfg.conf.ip, "ip"), (Opt::Tc, &ctx.cfg.conf.tc, "tc"), (Opt::Ipset, &ctx.cfg.conf.ipset, "ipset")];
    for (opt, v, dflt) in tools.into_iter().filter(|t| !(nftables(ctx) && t.0 == Opt::Ipset)) {
        if !v.is_empty() {
            w.emit_literal(&format!("{}={}", opt, dq_literal(v)));
            w.emit(&format!("[ -x \"${}\" ] || startup_error \"{}=${} does not exist or is not executable\"", opt, opt, opt));
        } else {
            w.emit(&format!("{}={}", opt, dflt));
        }
    }
    Ok(())
}

/// The variables set by the params file.
// (values as printed by dash's `export -p`)
fn export_params(ctx: &Ctx, w: &mut Writer) {
    let mut names: Vec<&String> = ctx.cfg.params.keys().collect();
    names.sort();
    let mut count = 0;
    for name in names {
        if name == "FW" {
            continue;
        }
        let value = ctx.cfg.params[name].trim_end_matches('\n');
        if count == 0 {
            w.emit("#\n# From the params file\n#");
        }
        count += 1;
        w.emit_literal(&format!("{}={}", name, shell_word(value)));
    }
}

fn script_initialize(ctx: &mut Ctx, rs: &RuleSet, w: &mut Writer) -> Result<()> {
    let ipv4 = ctx.family == Family::Ipv4;
    w.emit("\n#\n# This function initializes the global variables used by the program\n#\ninitialize()\n{\n    #\n    # Be sure that umask is sane\n    #\n    umask 077");
    w.emit("\n    #\n    # These variables are required by the library functions called in this script\n    #");
    w.push_indent();
    let product = ctx.family.product();
    let paths = ctx.cfg.paths.clone();
    w.emit(&format!("g_family={}", ctx.family.number()));
    w.emit_literal(&format!("g_confdir={}", shell_word(&paths.confdir().display().to_string())));
    w.emit(&format!("g_product={}", product));
    w.emit(&format!("g_program={}", product));
    w.emit_literal(&format!("g_basedir={}", shell_word(&paths.sharedir().display().to_string())));
    let mut cp = ctx.cfg.config_path.to_config_string();
    let dep = format!("{}/deprecated/", paths.sharedir().display());
    if !cp.ends_with(&dep) {
        cp.push(':');
        cp.push_str(&dep);
    }
    w.emit_literal(&format!("CONFIG_PATH={}", dq_literal(&cp)));
    w.emit("[ -f ${g_confdir}/vardir ] && . ${g_confdir}/vardir");
    w.emit_literal(&param_default("VARDIR", &paths.vardir().display().to_string()));
    w.emit_literal(&param_default("VARLIB", &paths.varlib.display().to_string()));
    w.emit_literal(&param_default("CONFDIR", &paths.confdir_parent.display().to_string()));
    w.emit_literal(&param_default("SHAREDIR", &paths.sharedir_parent.display().to_string()));
    w.emit("TEMPFILE=");
    propagateconfig(ctx, w);
    let dont_load = crate::zones::split_list(ctx.cfg.conf.dont_load.as_str(), "module")?.join(" ");
    w.emit("[ -n \"${COMMAND:=reload}\" ]");
    w.emit("[ -n \"${VERBOSITY:=0}\" ]");
    w.emit_literal(&param_default(Opt::Restorefile.name(), ctx.cfg.conf.restorefile.as_str()));
    if !ctx.cfg.opts.test {
        w.emit(&format!("SHOREWALLNG_VERSION=\"{}\"", crate::VERSION));
    }
    w.emit_literal(&format!("PATH={}", dq_literal(ctx.cfg.conf.path.as_str())));
    w.emit("TERMINATOR=fatal_error");
    w.emit_literal(&format!("DONT_LOAD={}", dq_literal(&dont_load)));
    w.emit("");
    set_chain_variables(ctx, w)?;
    // arptables; with nftables the
    // arprules entries are in the arp table that the load writes
    let need_arptables = !nftables(ctx) && (rs.rules.arp.is_some() || ctx.cfg.conf.save_arptables);
    let arptables = if nftables(ctx) { String::new() } else { ctx.cfg.conf.arptables.clone() };
    if !arptables.is_empty() {
        w.emit_literal(&format!("ARPTABLES={}", dq_literal(&arptables)));
        w.emit("[ -x \"$ARPTABLES\" ] || startup_error \"ARPTABLES=$ARPTABLES does not exist or is not executable\"");
    } else if need_arptables {
        w.emit("[ -z \"$ARPTABLES\" ] && ARPTABLES=$(mywhich arptables)");
        w.emit("[ -n \"$ARPTABLES\" -a -x \"$ARPTABLES\" ] || startup_error \"Can't find arptables executable\"");
    }
    if need_arptables {
        w.emit("ARPTABLES_RESTORE=${ARPTABLES}-restore");
        w.emit("[ -x \"$ARPTABLES_RESTORE\" ] || startup_error \"$ARPTABLES_RESTORE does not exist or is not executable\"");
    }
    export_params(ctx, w);
    w.emit_all(&["", "g_stopping=", "", "#", "# The library requires that ${VARDIR} exist", "#", "[ -d ${VARDIR} ] || mkdir -p ${VARDIR}"]);
    if ctx.cfg.conf.docker && nftables(ctx) {
        nft::docker_variables(w);
    } else if ctx.cfg.conf.docker {
        w.emit_all(&["", "chain_exists DOCKER nat && chain_exists DOCKER && g_docker=Yes"]);
        w.emit("chain_exists DOCKER-INGRESS && g_dockeringress=Yes");
        w.emit("chain_exists DOCKER-USER && g_dockeruser=Yes");
        w.emit("chain_exists DOCKER-ISOLATION && g_dockeriso=Yes");
        w.emit("chain_exists DOCKER-ISOLATION-STAGE-1 && g_dockerisostage=Yes");
    }
    w.pop_indent();
    w.emit("}\n");

    let call_acasts_s = if !ipv4 && !ctx.cfg.caps.feature(Cap::Addrtype) { generate_all_acasts(ctx, w) } else { String::new() };
    let call_acasts = call_acasts_s.as_str();

    w.emit("\n#\n# Set global variables holding detected IP information\n#\ndetect_configuration()\n{");
    w.push_indent();
    let global = rs.rt.have_global_variables(&ctx.cfg.caps);
    let optional_ifs = rs.prov.optional_interfaces(&ctx.zones);
    if rs.rt.have_address_variables() || !optional_ifs.is_empty() {
        w.emit_all(&["local interface", "", "interface=\"$1\"", ""]);
    }
    if rs.prov.have_providers() {
        providers::map_provider_to_interface(rs, w);
    }
    if !global.is_empty() {
        use crate::rtvars::GlobalVars;
        if global.contains(GlobalVars::NOT_RESTORE) {
            w.emit("case $COMMAND in");
            w.push_indent();
            w.emit("restore)");
            w.push_indent();
            if global == GlobalVars::all() {
                verify_required_interfaces(ctx, w, false)?;
                set_global_variables(ctx, rs, w, !ipv4, false, call_acasts)?;
                providers::handle_optional_interfaces(ctx, rs, w)?;
            }
            w.emit(";;");
            w.pop_indent();
            w.emit("*)");
            w.push_indent();
        }
        verify_required_interfaces(ctx, w, true)?;
        set_global_variables(ctx, rs, w, true, true, call_acasts)?;
        providers::handle_optional_interfaces(ctx, rs, w)?;
        if global.contains(GlobalVars::NOT_RESTORE) {
            w.emit(";;");
            w.pop_indent();
            w.pop_indent();
            w.emit("esac");
        }
    } else {
        verify_required_interfaces(ctx, w, true)?;
        if !providers::handle_optional_interfaces(ctx, rs, w)? {
            w.emit("true");
        }
    }
    w.pop_indent();
    w.emit("\n}\n");
    Ok(())
}

/// Wait for the `wait=` interfaces and check the `required` ones.
fn verify_required_interfaces(ctx: &Ctx, w: &mut Writer, generate_case: bool) -> Result<bool> {
    let mut rv = false;
    let interfaces = ctx.zones.find_interfaces_by_option("wait", false);
    if !interfaces.is_empty() {
        let mut first = true;
        w.emit("local waittime\n");
        w.emit("case \"$COMMAND\" in");
        w.push_indent();
        w.emit("start|reload|restore|enable)");
        w.push_indent();
        for i in &interfaces {
            let wait = ctx.zones.get_interface_option(i, "wait")?.unwrap_or(0);
            if !first {
                w.emit("");
            }
            first = false;
            if wait != 0 {
                let physical = ctx.zones.get_physical(i)?;
                if let Some(p) = physical.strip_suffix('+') {
                    w.emit_all(&[
                        &format!("waittime={}", wait),
                        "",
                        "for interface in $(find_all_interfaces); do",
                        "    case $interface in",
                        &format!("        {}*)", p),
                        "            while [ $waittime -gt 0 ]; do",
                        "                interface_is_usable $interface && break",
                        "                sleep 1",
                        "                waittime=$(($waittime - 1))",
                        "            done",
                        "            ;;",
                        "    esac",
                        "done",
                        "",
                    ]);
                } else {
                    w.emit(&format!("if ! interface_is_usable {}; then", physical));
                    w.emit(&format!("    waittime={}", wait));
                    w.emit("");
                    w.emit("    while [ $waittime -gt 0 ]; do");
                    w.emit("        sleep 1");
                    w.emit(&format!("        interface_is_usable {} && break", physical));
                    w.emit("        waittime=$(($waittime - 1))");
                    w.emit("    done");
                    w.emit("fi");
                }
            }
        }
        w.emit(";;\n");
        w.pop_indent();
        w.pop_indent();
        w.emit("esac\n");
        rv = true;
    }
    let interfaces = ctx.zones.find_interfaces_by_option("required", false);
    if !interfaces.is_empty() {
        if generate_case {
            w.emit("case \"$COMMAND\" in");
            w.push_indent();
            w.emit("start|reload|restore)");
            w.push_indent();
        }
        for i in &interfaces {
            let physical = ctx.zones.get_physical(i)?;
            if let Some(p) = physical.strip_suffix('+') {
                let base = crate::rtvars::rt_base(&ctx.zones, &physical).to_ascii_uppercase();
                w.emit_all(&[
                    &format!("SW_{}_IS_UP=\n", base),
                    "for interface in $(find_all_interfaces); do",
                    "    case $interface in",
                    &format!("        {}*)", p),
                    &format!("            interface_is_usable $interface && SW_{}_IS_UP=Yes && break", base),
                    "            ;;",
                    "    esac",
                    "done",
                    "",
                    &format!("if [ -z \"$SW_{}_IS_UP\" ]; then", base),
                    &format!("    startup_error \"None of the required interfaces {}* are available\"", p),
                    "fi\n",
                ]);
            } else {
                w.emit(&format!("if ! interface_is_usable {}; then", physical));
                w.emit(&format!("    startup_error \"Required interface {} not available\"", physical));
                w.emit("fi\n");
            }
        }
        if generate_case {
            w.emit(";;");
            w.pop_indent();
            w.pop_indent();
            w.emit("esac\n");
        }
        rv = true;
    }
    Ok(rv)
}

/// The code that sets ALL_ACASTS; emits a `generate_all_acasts()` function when
/// interfaces have the `omitanycast` option. Returns the call to put in
/// `detect_configuration()`.
fn generate_all_acasts(ctx: &Ctx, w: &mut Writer) -> String {
    let (mut acasts, mut noacasts, mut wildacasts, mut wildnoacasts): (Vec<String>, Vec<String>, Vec<String>, Vec<String>) = Default::default();
    for n in ctx.zones.all_interfaces() {
        let i = &ctx.zones.interfaces[&n];
        if i.opt("port") != 0 || i.opt("unmanaged") != 0 {
            continue;
        }
        let omit = i.opt("omitanycast") != 0;
        if i.physwild {
            let physical = i.physical.replacen('+', "*", 1);
            let list = if omit { &mut wildnoacasts } else { &mut wildacasts };
            if physical == "*" {
                *list = vec!["*".to_string()];
            } else {
                list.push(physical);
            }
        } else if omit {
            noacasts.push(i.physical.clone());
        } else {
            acasts.push(i.physical.clone());
        }
    }
    if noacasts.is_empty() && wildnoacasts.is_empty() {
        return "ALL_ACASTS=\"$(get_all_acasts)\"".to_string();
    }
    if wildacasts.is_empty() {
        wildacasts = vec!["*".to_string()];
    }
    w.emit_all(&["#\n# Populate the ALL_ACASTS variable\n#", "generate_all_acasts()", "{"]);
    w.push_indent();
    w.emit_all(&["ALL_ACASTS=", "", "for iface in $(find_all_interfaces1); do"]);
    w.push_indent();
    w.emit("case $iface in");
    w.push_indent();
    let add = ["    if [ -n \"$ALL_ACASTS\" ]; then", "        ALL_ACASTS=\"$ALL_ACASTS $(get_interface_acasts $iface)\"", "    else", "        ALL_ACASTS=\"$(get_interface_acasts $iface)\"", "    fi", "    ;;"];
    if !noacasts.is_empty() {
        // (wildacasts is never empty here)
        w.emit_all(&[&format!("{})", noacasts.join("|")), "    ;;"]);
    }
    if !wildnoacasts.is_empty() {
        if !acasts.is_empty() {
            w.emit(&format!("{})", acasts.join("|")));
            w.emit_all(&add);
        }
        w.emit_all(&[&format!("{})", wildnoacasts.join("|")), "    ;;"]);
    } else {
        wildacasts = vec!["*".to_string()];
    }
    w.emit(&format!("{})", wildacasts.join("|")));
    w.emit_all(&add);
    w.pop_indent();
    w.emit("esac");
    w.pop_indent();
    w.emit("done");
    w.pop_indent();
    w.emit("}\n");
    "generate_all_acasts".to_string()
}

/// Run-time checks of the `&{name}`/`%{name}` and `%{name}` port variables.
// in the order the variables were first used
fn verify_address_variables(ctx: &Ctx, rs: &RuleSet, w: &mut Writer) {
    if nftables(ctx) {
        return nft::verify_address_variables(ctx, rs, w);
    }
    let nil = crate::rtvars::nilip(ctx.family);
    for (variable, t) in rs.ms.address_variables.iter() {
        let address = format!("${}", variable);
        if *t == '&' {
            w.emit_all(&[&format!("[ -n \"{a}\" ] || startup_error \"Address variable {v} had not been assigned an address\"", a = address, v = variable), "", &format!("if qt $g_tool -A INPUT -s {}; then", address)]);
        } else {
            w.emit_all(&[&format!("if [ -z \"{}\" ]; then", address), &format!("    {}={}", variable, nil), &format!("elif qt $g_tool -A INPUT -s {}; then", address)]);
        }
        w.emit_all(&[&format!("    qt $g_tool -D INPUT -s {}", address), "else", &format!("    startup_error \"Invalid value ({}) for address variable {}\"", address, variable), "fi\n"]);
    }
    for variable in rs.ms.port_variables.iter() {
        let port = format!("${}", variable);
        w.emit_all(&[
            &format!("if [ -z \"{}\" ]; then", port),
            &format!("    {}=255", variable),
            &format!("elif qt $g_tool -A INPUT -p 6 --dport {}; then", port),
            &format!("    qt $g_tool -D INPUT -p 6 --dport {}", variable),
            "else",
            &format!("    startup_error \"Invalid valid ({}) for port variable {}\"", port, variable),
            "fi\n",
        ]);
    }
}

fn set_global_variables(ctx: &mut Ctx, rs: &RuleSet, w: &mut Writer, setall: bool, conditional: bool, call_acasts: &str) -> Result<()> {
    let rt = rs.rt.clone();
    if conditional {
        for (i, v) in &rt.addr {
            w.emit(&format!("[ -z \"$interface\" -o \"$interface\" = \"{}\" ] && {}", i, v));
        }
        for (i, v) in &rt.gateways {
            w.emit(&format!("if [ -z \"$interface\" -o \"$interface\" = \"{}\" ]; then", i));
            w.push_indent();
            w.emit(v);
            w.pop_indent();
            w.emit("fi\n");
        }
        for (i, v) in &rt.macs {
            w.emit(&format!("[ -z \"$interface\" -o \"$interface\" = \"{}\" ] && {}", i, v));
        }
    } else {
        for v in rt.addr.values() {
            w.emit(v);
        }
        for v in rt.gateways.values() {
            w.emit(&format!("{}\n", v));
        }
        for v in rt.macs.values() {
            w.emit(v);
        }
    }
    if setall {
        if conditional {
            for v in rt.addr.values().chain(rt.nets.values()) {
                w.emit(v);
            }
        }
        if !ctx.cfg.caps.feature(Cap::Addrtype) {
            if ctx.family == Family::Ipv4 {
                w.emit("ALL_BCASTS=\"$(get_all_bcasts) 255.255.255.255\"");
                for v in rt.bcasts.values() {
                    w.emit(v);
                }
            } else {
                w.emit(call_acasts);
                for v in rt.acasts.values() {
                    w.emit(v);
                }
            }
        }
    }
    Ok(())
}

/// The script's iptables-restore input.
impl Sink for &mut Writer {
    const PREVIEW: bool = false;

    fn open(&mut self) {
        self.emit("");
        self.emit("cat >&3 << __EOF__");
    }

    fn close(&mut self) {
        self.emit_unindented("__EOF__\n");
    }

    fn text(&mut self, line: &str) {
        self.emit_unindented(line);
    }

    fn command(&mut self, level: u32, line: &str) {
        self.emit(&format!("{}{}", "    ".repeat(level as usize), line));
    }

    fn literal_command(&mut self, level: u32, line: &str) {
        for _ in 0..level {
            self.push_indent();
        }
        self.emit_literal(line);
        for _ in 0..level {
            self.pop_indent();
        }
    }
}

fn create_netfilter_load(ctx: &mut Ctx, rs: &RuleSet, w: &mut Writer) -> Result<()> {
    let utility = if ctx.family == Family::Ipv4 { "iptables-restore" } else { "ip6tables-restore" };
    let util_var = if ctx.family == Family::Ipv4 { "IPTABLES_RESTORE" } else { "IP6TABLES_RESTORE" };
    w.emit("#\n# Create the input to iptables-restore/ip6tables-restore and pass that input to the utility\n#\nsetup_netfilter()\n{\n    local option");
    w.push_indent();
    w.emit_all(&["", "if [ \"$COMMAND\" = reload -a -n \"$g_counters\" ] && chain_exists $g_sha1sum1 && chain_exists $g_sha1sum2 ; then"]);
    let wait = ctx.cfg.caps.have(Cap::RestoreWaitOption);
    let timeout = ctx.cfg.conf.mutex_timeout.text.clone();
    if wait {
        w.emit(&format!("    option=\"--counters --wait \"{}", timeout));
    } else {
        w.emit("    option=\"--counters\"");
    }
    w.emit_all(&["", "    progress_message \"Reusing existing ruleset...\"", "", "else"]);
    w.push_indent();
    if wait {
        w.emit(&format!("option=\"--wait \"{}", timeout));
    } else {
        w.emit("option=");
    }
    w.save_progress_message(&format!("Preparing {} input...", utility));
    w.emit(&format!("exec 3>${{VARDIR}}/.{}-input", utility));
    let mut l = Load::new(w);
    l.enter_cat();
    if !ctx.cfg.opts.test {
        l.text("#");
        l.text(&format!("# Generated by shorewallng {} - {}", crate::VERSION, ctx.compiletime));
        l.text("#");
    }
    l.tables(&rs.chains, &rs.tables, true);
    l.ensure_cmd();
    let w = l.into_sink();
    w.pop_indent();
    w.emit("fi\n");
    w.emit_all(&["exec 3>&-", ""]);
    w.emit(&format!("[ -n \"$g_debug_iptables\" ] && command=debug_restore_input || command=\"${} $option\"", util_var));
    w.emit_all(&[
        "",
        "progress_message2 \"Running $command...\"",
        "",
        &format!("cat ${{VARDIR}}/.{}-input | $command # Use this nonsensical form to appease SELinux", utility),
        "if [ $? != 0 ]; then",
        &format!("    fatal_error \"{} Failed. Input is in ${{VARDIR}}/.{}-input\"", utility, utility),
        "fi",
    ]);
    w.pop_indent();
    w.emit("}\n");
    Ok(())
}

fn dump_zone_contents(ctx: &Ctx, w: &mut Writer) {
    for zone in &ctx.zones.order {
        let z = &ctx.zones.zones[zone];
        let mut entry = format!("{} {}", zone, z.ztype.name(ctx.family));
        if z.ztype == ZoneType::Bport {
            entry.push_str(&format!(":{}", z.bridge));
        }
        if let Some(m) = z.mark {
            entry.push_str(&format!(" mark={}", in_hex(m)));
        }
        let mut types: Vec<&crate::zones::HostType> = z.hosts.keys().collect();
        types.sort();
        for t in types {
            let ifs = &z.hosts[t];
            let mut names: Vec<&String> = ifs.keys().collect();
            names.sort();
            for iface in names {
                for g in &ifs[iface] {
                    if g.hosts.is_empty() {
                        continue;
                    }
                    let mut list = g.hosts.join(",");
                    if !g.exclusions.is_empty() {
                        list = format!("{}!{}", list, g.exclusions.join(","));
                    }
                    let phys = &ctx.zones.interfaces[iface].physical;
                    if ctx.family == Family::Ipv4 {
                        entry.push_str(&format!(" {}:{}", phys, list));
                    } else {
                        entry.push_str(&format!(" {}:<{}>", phys, list));
                    }
                }
            }
        }
        w.emit_unindented(&entry);
    }
}

fn save_policies(ctx: &Ctx, rs: &RuleSet, w: &mut Writer) {
    let all = ctx.zones.all_zones();
    for z1 in &all {
        for z2 in &all {
            let name = rs.chains.rules_chain(z1, z2);
            let Some(cid) = rs.chains.find(Table::Filter, &name) else { continue };
            let pid = rs.chains.get(cid).policychain();
            let (policy, referenced, pname) = match pid {
                Some(p) => (rs.chains.get(p).policy().unwrap_or(""), rs.chains.get(p).referenced, rs.chains.get(p).name.as_str()),
                None => (rs.chains.get(cid).policy().unwrap_or(""), false, ""),
            };
            if referenced {
                w.emit_unindented(&format!("{} \t=>\t{}\t{} using chain {}", z1, z2, policy, pname));
            } else if z1 != z2 {
                w.emit_unindented(&format!("{} \t=>\t{}\t{}", z1, z2, policy));
            }
        }
    }
}

fn dump_mark_layout(ctx: &Ctx, w: &mut Writer) {
    let g = &ctx.cfg.conf.globals;
    let mut dumpout = |name: &str, bits: u64, min: u64, max: u64, mask: u64| {
        if bits != 0 {
            if min == max {
                w.emit_unindented(&format!("{}:{} mask {}", name, min, in_hex(mask)));
            } else {
                w.emit_unindented(&format!("{}:{}-{} ({}-{}) mask {}", name, min, max, in_hex(min), in_hex(max), in_hex(mask)));
            }
        } else {
            w.emit_unindented(&format!("{}: Not Enabled", name));
        }
    };
    dumpout("Traffic Shaping", u64::from(ctx.cfg.conf.tc_bits), 0, g.tc_max, g.tc_mask);
    dumpout("User", g.user_bits as u64, g.tc_max + 1, g.user_mask, g.user_mask);
    dumpout("Provider", u64::from(ctx.cfg.conf.provider_bits), g.provider_min, g.provider_mask, g.provider_mask);
    dumpout("Zone", u64::from(ctx.cfg.conf.zone_bits), 1u64 << g.zone_offset.min(63), g.zone_mask, g.zone_mask);
    dumpout("Exclusion", 1, g.exclusion_mask, g.exclusion_mask, g.exclusion_mask);
    dumpout("TProxy", 1, g.tproxy_mark, g.tproxy_mark, g.tproxy_mark);
}

fn setup_forwarding(ctx: &Ctx, rs: &RuleSet, w: &mut Writer) -> Result<()> {
    let fwd = ctx.cfg.conf.ip_forwarding;
    if ctx.family == Family::Ipv4 {
        if fwd == TriValue::On {
            w.emit("echo 1 > /proc/sys/net/ipv4/ip_forward");
            w.emit("progress_message2 IPv4 Forwarding Enabled");
        } else if fwd == TriValue::Off {
            w.emit("echo 0 > /proc/sys/net/ipv4/ip_forward");
            w.emit("progress_message2 IPv4 Forwarding Disabled!");
        }
        w.emit("");
        if ctx.zones.have_bridges() {
            w.emit_all(&["echo 1 > /proc/sys/net/bridge/bridge-nf-call-iptables", ""]);
        }
    } else {
        if fwd == TriValue::On {
            w.emit("echo 1 > /proc/sys/net/ipv6/conf/all/forwarding");
            w.emit("progress_message2 IPv6 Forwarding Enabled");
        } else if fwd == TriValue::Off {
            w.emit("echo 0 > /proc/sys/net/ipv6/conf/all/forwarding");
            w.emit("progress_message2 IPv6 Forwarding Disabled!");
        }
        w.emit("");
        if ctx.zones.have_bridges() {
            w.emit_all(&["echo 1 > /proc/sys/net/bridge/bridge-nf-call-ip6tables", ""]);
        }
        let ifs = ctx.zones.find_interfaces_by_option("forward", false);
        if !ifs.is_empty() {
            w.save_progress_message("Setting up IPv6 Interface Forwarding...");
            for i in &ifs {
                let v = ctx.zones.get_interface_option(i, "forward")?.unwrap_or(0);
                let phys = ctx.zones.get_physical(i)?;
                proc_block(ctx, rs, w, &format!("/proc/sys/net/ipv6/conf/{}/forwarding", phys), v, &format!("WARNING: Cannot set IPv6 forwarding on {}", phys), i);
            }
        }
    }
    Ok(())
}

fn create_nfobjects(ctx: &Ctx, rs: &RuleSet, w: &mut Writer) {
    let mut objects: Vec<String> = rs.ms.nfobjects.iter().cloned().collect();
    objects.sort();
    if objects.is_empty() {
        return;
    }
    let nfacct = ctx.cfg.conf.nfacct.clone();
    if !nfacct.is_empty() {
        w.emit_literal(&format!("NFACCT={}", dq_literal(&nfacct)));
        w.emit("[ -x \"$NFACCT\" ] || startup_error \"NFACCT=$NFACCT does not exist or is not executable\"");
    } else {
        w.emit_all(&["NFACCT=$(mywhich nfacct)", "[ -n \"$NFACCT\" ] || startup_error \"No nfacct utility found\"", ""]);
    }
    for o in &objects {
        let o = shell_word(o);
        w.emit_all(&[&format!("if ! qt $NFACCT get {}; then", o), &format!("    $NFACCT add {}", o), "fi\n"]);
    }
}

fn script_define_firewall(ctx: &mut Ctx, rs: &RuleSet, w: &mut Writer, proxyarp: &[String]) -> Result<()> {
    let ipv4 = ctx.family == Family::Ipv4;
    if nftables(ctx) {
        ctx.diag.progress2("Creating nft input...");
        nft::setup_netfilter(ctx, rs, w)?;
    } else {
        let d = if ipv4 { "iptables" } else { "ip6tables" };
        ctx.diag.progress2(&format!("Creating {}-restore input...", d));
        create_netfilter_load(ctx, rs, w)?;
    }
    if let Some(a) = rs.rules.arp.as_ref().filter(|_| !nftables(ctx)) {
        a.create_load(w, ctx.cfg.opts.test, &ctx.compiletime);
    }
    if nftables(ctx) {
        nft::ipset_functions(&rs.ms.sets, w);
    } else {
        super::ipsets::create_save_ipsets(ctx, rs, w);
        super::ipsets::create_load_ipsets(ctx, rs, w);
    }

    w.emit("#\n# Start/Reload the Firewall\n#");
    w.emit("define_firewall() {\n    local options");
    w.push_indent();
    w.save_progress_message("Initializing...");

    if ctx.cfg.conf.exportmodules {
        let helpers = ctx.cfg.config_path.find_file("helpers");
        if helpers.is_file() {
            w.emit("echo MODULESDIR=\\\"$MODULESDIR\\\" > ${VARDIR}/.modulesdir");
            w.emit("cat > ${VARDIR}/.modules << EOF");
            if ctx.open_file("helpers", 1, false, false, 1)? {
                while let Some(l) = ctx.read_line(ReadOpts::NORMAL_READ)? {
                    w.emit_unindented(&l.text);
                }
            }
            w.emit_unindented("EOF");
            w.emit_all(&["", "reload_kernel_modules < ${VARDIR}/.modules"]);
        } else {
            w.emit("load_kernel_modules Yes");
        }
    } else {
        w.emit("load_kernel_modules Yes");
    }

    w.emit_all(&["", "run_init_exit", "", "load_ipsets", ""]);
    // with nftables, the named counters are objects of the table
    if !nftables(ctx) {
        create_nfobjects(ctx, rs, w);
    }
    verify_address_variables(ctx, rs, w);
    if nftables(ctx) {
        nft::save_dynamic_chains(ctx, rs, w);
        nft::delete_started_chain(w);
        if ipv4 {
            w.emit_all(&["", "delete_proxyarp", ""]);
        }
    } else {
        save_dynamic_chains(ctx, w)?;
        if ipv4 {
            w.emit("qt1 $IPTABLES -L shorewallng -n && qt1 $IPTABLES -F shorewallng && qt1 $IPTABLES -X shorewallng");
            w.emit_all(&["", "delete_proxyarp", ""]);
        } else {
            w.emit("qt1 $IP6TABLES -L shorewallng -n && qt1 $IP6TABLES -F shorewallng && qt1 $IP6TABLES -X shorewallng");
        }
    }
    if ctx.cfg.caps.feature(Cap::NatEnabled) {
        w.emit_all(&[
            "if [ -f ${VARDIR}/nat ]; then",
            "    while read external interface; do",
            "        del_ip_addr $external $interface",
            "    done < ${VARDIR}/nat",
            "",
            "    rm -f ${VARDIR}/nat",
            "fi\n",
        ]);
    }
    if !ipv4 {
        w.emit_all(&["", "delete_proxyndp", ""]);
    }
    if ctx.cfg.conf.clear_tc {
        w.emit("delete_tc1\n");
    }
    w.emit_all(&["setup_common_rules", ""]);
    w.emit_all(&["setup_routing_and_traffic_shaping", ""]);
    w.emit(if ipv4 { "cat > ${VARDIR}/proxyarp << '__EOF__'" } else { "cat > ${VARDIR}/proxyndp << '__EOF__'" });
    for l in proxyarp {
        w.emit_unindented(l);
    }
    w.emit_unindented("__EOF__");
    w.emit("cat > ${VARDIR}/zones << '__EOF__'");
    dump_zone_contents(ctx, w);
    w.emit_unindented("__EOF__");
    w.emit("cat > ${VARDIR}/policies << '__EOF__'");
    save_policies(ctx, rs, w);
    w.emit_unindented("__EOF__");
    w.emit("cat > ${VARDIR}/marks << '__EOF__'");
    dump_mark_layout(ctx, w);
    w.emit_unindented("__EOF__");
    w.emit("> ${VARDIR}/nat");
    for l in rs.rules.add_addresses_lines(ctx.cfg.conf.retain_aliases) {
        w.emit(&l);
    }

    let config_dir = ctx
        .cfg.config_path
        .dirs
        .first()
        .map(|p| {
            let abs = std::path::absolute(p).unwrap_or_else(|_| p.clone()).display().to_string();
            if abs.ends_with('/') { abs } else { format!("{}/", abs) }
        })
        .unwrap_or_default();
    restore_saved(ctx, rs, w, &config_dir)?;
    w.emit("else\n    setup_netfilter");
    w.push_indent();
    if rs.rules.arp.is_some() {
        if nftables(ctx) {
            w.emit("run_ip neigh flush nud stale nud reachable");
        } else {
            w.emit("setup_arptables");
        }
    }
    providers::setup_load_distribution(rs, w);
    w.pop_indent();
    w.emit("    conditionally_flush_conntrack\n");
    w.push_indent();
    setup_forwarding(ctx, rs, w)?;
    w.pop_indent();
    if nftables(ctx) {
        w.emit("    run_start_exit");
        nft::add_started_chain(w);
    } else {
        w.emit_all(&["    run_start_exit", "    do_iptables -N shorewallng", ""]);
        if ctx.cfg.caps.feature(Cap::RecentMatch) {
            w.emit("    do_iptables -A shorewallng -m recent --set --name %CURRENTTIME");
        }
    }
    w.emit_all(&[
        &format!("    set_state Started {}", shell_word(&config_dir)),
        "    my_pathname=$(my_pathname)",
        "    [ $my_pathname = ${VARDIR}/firewall ] || cp -f $my_pathname ${VARDIR}/firewall",
        "    run_started_exit",
        "fi\n",
    ]);
    w.emit("date > ${VARDIR}/restarted\n\ncase $COMMAND in\n    start)\n        mylogger daemon.info \"$g_product started\"\n        ;;\n    reload)\n        mylogger daemon.info \"$g_product reloaded\"\n        ;;\n    restore)\n        mylogger daemon.info \"$g_product restored\"\n        ;;\nesac");
    w.pop_indent();
    w.emit("}\n");
    Ok(())
}

/// The `restore` branch of `define_firewall`: load the iptables-save file
/// that `save` wrote (with nftables, the table that it saved).
fn restore_saved(ctx: &Ctx, rs: &RuleSet, w: &mut Writer, config_dir: &str) -> Result<()> {
    let ipv4 = ctx.family == Family::Ipv4;
    if nftables(ctx) {
        nft::restore(w);
    } else {
        restore_iptables(ctx, w, ipv4);
    }
    w.push_indent();
    providers::setup_load_distribution(rs, w);
    setup_forwarding(ctx, rs, w)?;
    w.pop_indent();
    w.emit(&format!("    set_state Started {}\n    run_restored_exit", shell_word(config_dir)));
    Ok(())
}

/// The loading part of the `restore` branch of the iptables script.
fn restore_iptables(ctx: &Ctx, w: &mut Writer, ipv4: bool) {
    w.emit_all(&["", "if [ $COMMAND = restore ]; then", "    iptables_save_file=${VARDIR}/$(basename $0)-iptables", "    if [ -f $iptables_save_file ]; then", "        [ -n \"$g_counters\" ] && options=--counters"]);
    if ipv4 {
        w.emit("        cat $iptables_save_file | $IPTABLES_RESTORE $options # Use this nonsensical form to appease SELinux");
        if ctx.cfg.conf.save_arptables {
            w.emit_all(&["", "        arptables_save_file=${VARDIR}/$(basename $0)-arptables", "        if [ -f $arptables_save_file ]; then", "            cat $arptables_save_file | $ARPTABLES_RESTORE", "        fi"]);
        }
    } else {
        w.emit("        cat $iptables_save_file | $IP6TABLES_RESTORE $options # Use this nonsensical form to appease SELinux");
    }
    w.emit_all(&["    else", "       fatal_error \"$iptables_save_file does not exist\"", "    fi", ""]);
}

fn save_dynamic_chains(ctx: &Ctx, w: &mut Writer) -> Result<()> {
    let ipv4 = ctx.family == Family::Ipv4;
    let tool = if ipv4 { "${IPTABLES}" } else { "${IP6TABLES}" };
    let utility = if ipv4 { "iptables-restore" } else { "ip6tables-restore" };
    w.emit("if [ \"$COMMAND\" = reload ]; then");
    w.push_indent();
    w.emit_all(&["if [ -n \"$g_counters\" ]; then", &format!("    {}-save --counters | grep -vE '[ :]shorewallng ' > ${{VARDIR}}/.{}-input", tool, utility), "fi\n"]);
    if ctx.cfg.caps.feature(Cap::IptablesS) {
        w.emit(&format!(
            "if chain_exists 'UPnP -t nat'; then\n    {t} -t nat -S UPnP | tail -n +2 > ${{VARDIR}}/.UPnP\nelse\n    rm -f ${{VARDIR}}/.UPnP\nfi\n\nif chain_exists forwardUPnP; then\n    {t} -S forwardUPnP | tail -n +2 > ${{VARDIR}}/.forwardUPnP\nelse\n    rm -f ${{VARDIR}}/.forwardUPnP\nfi\n\nif chain_exists dynamic; then\n    {t} -S dynamic | tail -n +2 | fgrep -v -- '-j ACCEPT' > ${{VARDIR}}/.dynamic\nelse\n    rm -f ${{VARDIR}}/.dynamic\nfi",
            t = tool
        ));
        if ctx.cfg.conf.miniupnpd {
            w.emit(&format!("\nif chain_exists 'MINIUPNPD-POSTROUTING -t nat'; then\n    {t} -t nat -S MINIUPNPD-POSTROUTING | tail -n +2 > ${{VARDIR}}/.MINIUPNPD-POSTROUTING\nelse\n    rm -f ${{VARDIR}}/.MINIUPNPD-POSTROUTING\nfi", t = tool));
        }
    } else {
        w.emit(&format!(
            "if chain_exists 'UPnP -t nat'; then\n    {u} -t nat | grep '^-A UPnP ' > ${{VARDIR}}/.UPnP\nelse\n    rm -f ${{VARDIR}}/.UPnP\nfi\n\nif chain_exists forwardUPnP; then\n    {u} -t filter | grep '^-A forwardUPnP ' > ${{VARDIR}}/.forwardUPnP\nelse\n    rm -f ${{VARDIR}}/.forwardUPnP\nfi\n\nif chain_exists dynamic; then\n    {u} -t filter | grep '^-A dynamic ' > ${{VARDIR}}/.dynamic\nelse\n    rm -f ${{VARDIR}}/.dynamic\nfi",
            u = utility
        ));
        if ctx.cfg.conf.miniupnpd {
            w.emit(&format!("\nif chain_exists 'MINIUPNPD-POSTROUTING -t nat'; then\n    {u} -t nat | grep '^-A MINIUPNPD-POSTROUTING' > ${{VARDIR}}/.MINIUPNPD-POSTROUTING\nelse\n    rm -f ${{VARDIR}}/.MINIUPNPD-POSTROUTING    \nfi", u = utility));
        }
    }
    w.pop_indent();
    w.emit("else");
    w.push_indent();
    w.emit("rm -f ${VARDIR}/.UPnP\nrm -f ${VARDIR}/.forwardUPnP");
    w.pop_indent();
    w.emit("fi");
    if ctx.cfg.conf.docker {
        w.emit("");
        save_docker_rules(ctx, w, tool);
        w.emit("");
    }
    w.emit("");
    Ok(())
}

fn save_docker_rules(ctx: &Ctx, w: &mut Writer, tool: &str) {
    let bridge = ctx.cfg.conf.docker_bridge.clone();
    w.emit_all(&[
        "if [ -n \"$g_docker\" ]; then",
        &format!("    {} -t nat -S DOCKER | tail -n +2 > ${{VARDIR}}/.nat_DOCKER", tool),
        &format!("    {} -t nat -S OUTPUT | tail -n +2 | fgrep DOCKER > ${{VARDIR}}/.nat_OUTPUT", tool),
        &format!("    {} -t nat -S POSTROUTING | tail -n +2 | fgrep -v SHOREWALLNG | fgrep -v LIBVIRT > ${{VARDIR}}/.nat_POSTROUTING", tool),
        &format!("    {} -t filter -S DOCKER | tail -n +2 > ${{VARDIR}}/.filter_DOCKER", tool),
        "    rm -f ${VARDIR}/.filter_DOCKER-*",
        &format!("    [ -n \"$g_dockeringress\"  ] && {} -t filter -S DOCKER-INGRESS   | tail -n +2 > ${{VARDIR}}/.filter_DOCKER-INGRESS", tool),
        &format!("    [ -n \"$g_dockeruser\"     ] && {} -t filter -S DOCKER-USER      | tail -n +2 > ${{VARDIR}}/.filter_DOCKER-USER", tool),
        &format!("    [ -n \"$g_dockeriso\"      ] && {} -t filter -S DOCKER-ISOLATION | tail -n +2 > ${{VARDIR}}/.filter_DOCKER-ISOLATION", tool),
        "",
        "    if [ -n \"$g_dockerisostage\" ]; then",
        &format!("        {} -t filter -S DOCKER-ISOLATION-STAGE-1 | tail -n +2 > ${{VARDIR}}/.filter_DOCKER-ISOLATION-STAGE-1", tool),
        &format!("        {} -t filter -S DOCKER-ISOLATION-STAGE-2 | tail -n +2 > ${{VARDIR}}/.filter_DOCKER-ISOLATION-STAGE-2", tool),
        "    fi",
        "",
    ]);
    if ctx.zones.known_interface(&bridge).is_some() {
        w.emit(&format!("    {} -t filter -S FORWARD | grep '^-A FORWARD.*[io] br-[a-z0-9]\\{{12\\}}' > ${{VARDIR}}/.filter_FORWARD", tool));
    } else {
        w.emit(&format!("    {} -t filter -S FORWARD | egrep '^-A FORWARD.*[io] ({}|br-[a-z0-9]{{12}})' > ${{VARDIR}}/.filter_FORWARD", tool, sq_inner(&bridge)));
    }
    w.emit_all(&[
        "    [ -s ${VARDIR}/.filter_FORWARD ] || rm -f ${VARDIR}/.filter_FORWARD",
        "else",
        "    rm -f ${VARDIR}/.nat_DOCKER",
        "    rm -f ${VARDIR}/.nat_OUTPUT",
        "    rm -f ${VARDIR}/.nat_POSTROUTING",
        "    rm -f ${VARDIR}/.filter_DOCKER",
        "    rm -f ${VARDIR}/.filter_DOCKER-INGRESS",
        "    rm -f ${VARDIR}/.filter_DOCKER-USER",
        "    rm -f ${VARDIR}/.filter_DOCKER-ISOLATION*",
        "    rm -f ${VARDIR}/.filter_FORWARD",
        "fi",
    ]);
}

fn compile_stop_firewall(ctx: &mut Ctx, rs: &RuleSet, w: &mut Writer) -> Result<()> {
    let ipv4 = ctx.family == Family::Ipv4;
    // a new chain table for the stopped firewall
    let goto = ctx.cfg.caps.feature(Cap::GotoTarget);
    let mut c = Chains::new(ctx.family, goto);
    c.kludgefree = ctx.cfg.caps.feature(Cap::Kludgefree);
    let nat_input = ctx.cfg.caps.feature(Cap::NatInputChain);
    let mf = ctx.cfg.caps.feature(Cap::MangleForward);
    c.initialize_chain_table(false, nat_input, mf)?;
    if ctx.cfg.conf.docker {
        c.init_docker_chains(false)?;
    }
    // the rule builder, continued from the rule set's state, with the stop
    // table (only the chain table is new)
    let mut sb = RuleBuilder::resume(ctx, rs, c);
    let tables = crate::compiler::valid_tables(&sb.cx.cfg)?;
    let absent = sb.cx.cfg.conf.adminisabsentminded;
    let input = sb.chains.id(Table::Filter, "INPUT")?;
    let output = sb.chains.id(Table::Filter, "OUTPUT")?;
    let forward = sb.chains.id(Table::Filter, "FORWARD")?;

    w.emit("#\n# Stop/restore the firewall after an error or because of a 'stop' or 'clear' command\n#\nstop_firewall() {\n");
    if absent {
        sb.chains.set_builtin_policy(output, "ACCEPT");
    }
    if nftables(sb.cx) {
        nft::stop_preamble(rs.chains.find(Table::Filter, "dynamic").is_some(), w);
    } else {
        let save = if ipv4 { "${IPTABLES}-save" } else { "${IP6TABLES}-save" };
        w.emit(&format!(
            "    deletechain() {{\n        qt $IPTABLES -L $1 -n && qt $IPTABLES -F $1 && qt $IPTABLES -X $1\n    }}\n\n    case $COMMAND in\n        stop|clear|restore)\n            if chain_exists dynamic; then\n                {save} -t filter | grep '^-A dynamic' | fgrep -v -- '-j ACCEPT' > ${{VARDIR}}/.dynamic\n            fi\n            ;;\n        *)\n            set +x\n",
            save = save
        ));
    }
    if nftables(sb.cx) {
        w.emit(&nft::stop_restorefile(STOP_PART1));
    } else {
        w.emit(STOP_PART1);
    }
    // with nftables, Docker's rules stay in Docker's own tables
    if sb.cx.cfg.conf.docker && !nftables(sb.cx) {
        let tool = if ipv4 { "${IPTABLES}" } else { "${IP6TABLES}" };
        w.push_indent();
        w.emit("if [ $COMMAND = stop ]; then");
        w.push_indent();
        save_docker_rules(sb.cx, w, tool);
        w.pop_indent();
        w.emit("fi\n");
        w.pop_indent();
    }
    if sb.cx.cfg.caps.feature(Cap::NatEnabled) {
        w.emit("    if [ -f ${VARDIR}/nat ]; then\n        while read external interface; do\n      \t    del_ip_addr $external $interface\n\tdone < ${VARDIR}/nat\n\n\trm -f ${VARDIR}/nat\n    fi\n");
    }
    if ipv4 {
        w.emit("    if [ -f ${VARDIR}/proxyarp ]; then\n\twhile read address interface external haveroute; do\n\t    qtnoin $IP -4 neigh del proxy $address dev $external\n\t    [ -z \"${haveroute}${g_noroutes}\" ] && qtnoin $IP -4 route del $address/32 dev $interface\n\t    f=/proc/sys/net/ipv4/conf/$interface/proxy_arp\n\t    [ -f $f ] && echo 0 > $f\n\tdone < ${VARDIR}/proxyarp\n\n        rm -f ${VARDIR}/proxyarp\n    fi\n");
    } else {
        w.emit("    if [ -f ${VARDIR}/proxyndp ]; then\n\twhile read address interface external haveroute; do\n\t    qtnoin $IP -6 neigh del proxy $address dev $external\n\t    [ -z \"${haveroute}${g_noroutes}\" ] && qtnoin $IP -6 route del $address/128 dev $interface\n\t    f=/proc/sys/net/ipv4/conf/$interface/proxy_ndp\n\t    [ -f $f ] && echo 0 > $f\n\tdone < ${VARDIR}/proxyndp\n\n        rm -f ${VARDIR}/proxyndp\n    fi\n");
    }
    w.push_indent();
    if sb.cx.cfg.conf.clear_tc {
        w.emit("delete_tc1");
    }
    w.emit("undo_routing");
    w.emit(&format!("restore_default_route {}", sb.cx.cfg.conf.text(Opt::UseDefaultRt)));
    if sb.cx.cfg.conf.docker {
        let bridge = sb.cx.cfg.conf.docker_bridge.clone();
        let iref = sb.cx.zones.known_interface(&bridge);
        sb.chains.create_docker_rules(&bridge, iref.is_some(), iref.as_ref().is_some_and(|i| i.opt("routeback") != 0), sb.state_imatch("ESTABLISHED,RELATED"))?;
    }

    if absent {
        for ch in [input, forward] {
            sb.chains.add_ijump(ch, Jump::J, "ACCEPT", sb.state_imatch("ESTABLISHED,RELATED"))?;
        }
    }
    if !ipv4 {
        sb.chains.add_ijump(input, Jump::J, "ACCEPT", vec![Match::s(crate::ipaddrs::IPV6_LINKLOCAL)])?;
        sb.chains.add_ijump(input, Jump::J, "ACCEPT", vec![Match::d(crate::ipaddrs::IPV6_LINKLOCAL)])?;
        sb.chains.add_ijump(input, Jump::J, "ACCEPT", vec![Match::d(crate::ipaddrs::IPV6_MULTICAST)])?;
        if !absent {
            sb.chains.add_ijump(output, Jump::J, "ACCEPT", vec![Match::d(crate::ipaddrs::IPV6_LINKLOCAL)])?;
            sb.chains.add_ijump(output, Jump::J, "ACCEPT", vec![Match::d(crate::ipaddrs::IPV6_MULTICAST)])?;
        }
    }
    process_stoppedrules(&mut sb)?;
    if !ipv4 {
        let chain = sb.chains.new_chain(Table::Filter, "AllowICMPs")?;
        for t in [1, 2, 3, 4, 130, 131, 132, 133, 134, 135, 136, 137, 141, 142, 143, 148, 149, 151, 152, 153] {
            sb.chains.add_ijump(chain, Jump::J, "ACCEPT", vec![Match::p(format!("58 --icmpv6-type {}", t))])?;
        }
        for ch in [input, output, forward] {
            if ch == output && absent {
                continue;
            }
            sb.chains.add_ijump(ch, Jump::J, chain, vec![Match::p("58")])?;
        }
    }
    let lo = if sb.cx.zones.loopback_interface.is_empty() { "lo".to_string() } else { sb.cx.zones.loopback_interface.clone() };
    if sb.cx.cfg.caps.feature(Cap::IfaceMatch) {
        sb.chains.add_ijump(input, Jump::J, "ACCEPT", vec![Match::module("iface", "--dev-in --loopback")])?;
        if !absent {
            sb.chains.add_ijump(output, Jump::J, "ACCEPT", vec![Match::module("iface", "--dev-out --loopback")])?;
        }
    } else {
        sb.chains.add_ijump(input, Jump::J, "ACCEPT", vec![Match::i(lo.clone())])?;
        if !absent {
            sb.chains.add_ijump(output, Jump::J, "ACCEPT", vec![Match::o(lo)])?;
        }
    }
    let dhcp = sb.cx.zones.find_interfaces_by_option("dhcp", false);
    if !dhcp.is_empty() {
        let ports = if ipv4 { "67:68" } else { "546:547" };
        for i in &dhcp {
            let mut m = vec![Match::p(format!("udp --dport {}", ports))];
            m.extend(sb.imatch_source_dev(i)?);
            sb.chains.add_ijump(input, Jump::J, "ACCEPT", m)?;
            if !absent {
                let mut m = vec![Match::p(format!("udp --dport {}", ports))];
                m.extend(sb.imatch_dest_dev(i)?);
                sb.chains.add_ijump(output, Jump::J, "ACCEPT", m)?;
            }
            let mut m = vec![Match::p(format!("udp --dport {}", ports))];
            m.extend(sb.imatch_source_dev(i)?);
            m.extend(sb.imatch_dest_dev(i)?);
            sb.chains.add_ijump(forward, Jump::J, "ACCEPT", m)?;
        }
    }
    w.emit("");
    if nftables(sb.cx) {
        if !ipv4 {
            for b in sb.cx.zones.all_bridges() {
                let mut m = vec![Match::p("58")];
                m.extend(sb.match_source_dev(&b, false)?);
                m.extend(sb.match_dest_dev(&b, false)?);
                sb.chains.add_ijump(forward, Jump::J, "ACCEPT", m)?;
            }
        }
        nft::stop_load(&sb, &tables, w)?;
    } else {
        create_stop_load(&sb, &tables, w);
    }
    // A stopped firewall does not route: with IP_FORWARDING=On (which
    // start turned on) or Off, stop turns forwarding off, and so does clear,
    // which stops the firewall first.
    // With Keep it is left alone.
    let fwd = sb.cx.cfg.conf.ip_forwarding;
    let forwarding = |w: &mut Writer, file: &str, fam: &str| match fwd {
        TriValue::On | TriValue::Off => w.emit_all(&[&format!("echo 0 > {}", file), &format!("progress_message2 {} Forwarding Disabled!", fam)]),
        _ => {}
    };
    if ipv4 {
        // with nftables, the stopped ruleset's load deletes the arp table
        if rs.rules.arp.is_some() && !nftables(sb.cx) {
            w.emit_all(&["$ARPTABLES -F", ""]);
        }
        forwarding(w, "/proc/sys/net/ipv4/ip_forward", "IPv4");
    } else {
        if !nftables(sb.cx) {
            for b in sb.cx.zones.all_bridges() {
                let rule = format!("{}{}", matches_text(&sb.match_source_dev(&b, false)?), matches_text(&sb.match_dest_dev(&b, false)?));
                w.emit(&format!("do_iptables -A FORWARD -p 58 {}-j ACCEPT", rule));
            }
        }
        forwarding(w, "/proc/sys/net/ipv6/conf/all/forwarding", "IPv6");
    }
    w.pop_indent();
    w.emit("\n    rm -f ${VARDIR}/*.address\n    rm -f ${VARDIR}/*.gateway\n    rm -f ${VARDIR}/*.status\n\n    run_stopped_exit");
    if nftables(sb.cx) {
        nft::stop_saves_sets(&sb.ms.sets, w);
    } else if super::ipsets::have_sets(sb.cx, &sb.tc, &sb.ms) {
        w.emit_all(&["", "    save_ipsets ${VARDIR}/ipsets.save"]);
    }
    w.emit("\n\n    set_state \"Stopped\"\n    mylogger daemon.info \"$g_product Stopped\"\n\n    case $COMMAND in\n    stop|clear)\n\t;;\n    *)\n\t#\n\t# The firewall is being stopped when we were trying to do something\n\t# else. Kill the shell in case we're running in a subshell\n\t#\n\tkill $$\n\t;;\n    esac\n}\n");
    Ok(())
}

/// The stopped ruleset of `stop_firewall`, loaded with iptables-restore.
fn create_stop_load(sb: &RuleBuilder<'_>, tables: &[Table], w: &mut Writer) {
    let ipv4 = sb.cx.family == Family::Ipv4;
    let utility = if ipv4 { "iptables-restore" } else { "ip6tables-restore" };
    let util_var = if ipv4 { "IPTABLES_RESTORE" } else { "IP6TABLES_RESTORE" };
    w.emit("");
    w.save_progress_message(&format!("Preparing {} input...", utility));
    w.emit(&format!("exec 3>${{VARDIR}}/.{}-stop-input", utility));
    let mut l = Load::new(w);
    l.enter_cat();
    if !sb.cx.cfg.opts.test {
        l.text("#");
        l.text(&format!("# Generated by shorewallng {} - {}", crate::VERSION, sb.cx.compiletime));
        l.text("#");
    }
    l.tables(&sb.chains, tables, false);
    l.enter_cmd();
    let w = l.into_sink();
    if sb.cx.cfg.caps.have(Cap::RestoreWaitOption) {
        w.emit(&format!("[ -n \"$g_debug_iptables\" ] && command=debug_restore_input || command=\"${} --wait {}\"", util_var, sb.cx.cfg.conf.mutex_timeout.text));
    } else {
        w.emit(&format!("[ -n \"$g_debug_iptables\" ] && command=debug_restore_input || command=${}", util_var));
    }
    w.emit_all(&[
        "",
        "progress_message2 \"Running $command...\"",
        "",
        &format!("cat ${{VARDIR}}/.{}-stop-input | $command # Use this nonsensical form to appease SELinux", utility),
        "",
        "if [ $? != 0 ]; then",
        "    error_message \"ERROR: $command Failed.\"",
        "fi\n",
    ]);
}

/// Process the stoppedrules file into the stop builder's chain table (the
/// one used when the firewall is stopped).
/// Only plain `ACCEPT` rules between interfaces are supported.
pub fn process_stoppedrules(sb: &mut RuleBuilder) -> Result<bool> {
    use crate::chains::expand::ExpandArgs;
    use crate::chains::Restriction;
    use crate::config::columns::{split_column_list, split_line, SplitOpts};
    let mut result = false;
    if !sb.open_file("stoppedrules", 1, true, false, 1)? {
        return Ok(false);
    }
    let fname = sb.cx.cfg.config_path.find_file("stoppedrules").display().to_string();
    let absent = sb.cx.cfg.conf.adminisabsentminded;
    let fw = sb.cx.zones.firewall_zone().to_string();
    let mut first = true;
    while let Some(l) = sb.read(ReadOpts::NORMAL_READ)? {
        if first {
            first = false;
            sb.cx.diag.progress2(&format!("Processing {}...", fname));
            if !absent {
                for ch in ["INPUT", "FORWARD"] {
                    let id = sb.chains.id(Table::Filter, ch)?;
                    let m = sb.state_imatch("ESTABLISHED,RELATED");
                    sb.chains.insert_ijump(id, Jump::J, "ACCEPT", 0, m)?;
                }
            }
        }
        result = true;
        // a line of the file; a column is `None` when omitted or `-`
        let [target, source, dest, protos, ports, sports] = split_line(&l.text, "stoppedrules file", &["target", "source", "dest", "proto", "dport", "sport"], &SplitOpts::default())?.take();
        let mut target = match target {
            Some(t) if matches!(t.as_str(), "ACCEPT" | "DROP" | "NOTRACK") => t,
            t => return Err(sb.err(crate::diag::ErrorKind::InvalidValue, format!("Invalid TARGET ({})", t.as_deref().unwrap_or("-")))),
        };
        // no SOURCE or DEST: empty for expand_rule
        let (mut source, mut dest) = (source.unwrap_or_default(), dest.unwrap_or_default());
        let raw = target == "NOTRACK" || target == "DROP";
        let table = if raw { Table::Raw } else { Table::Filter };
        let mut chain = None;
        let mut restriction = Restriction::empty();
        if raw {
            if !sb.cx.cfg.caps.feature(Cap::RawTable) {
                return Err(sb.err(crate::diag::ErrorKind::Capability, "NOTRACK requires the Raw Table capability"));
            }
            chain = Some(sb.chains.id(Table::Raw, "PREROUTING")?);
            restriction = Restriction::PREROUTE | Restriction::DESTIFACE_DISALLOW;
        }
        if source == fw {
            chain = Some(sb.chains.id(table, "OUTPUT")?);
            source.clear();
            restriction = Restriction::OUTPUT;
        } else if let Some(s) = source.strip_prefix(&format!("{}:", fw)) {
            source = s.to_string();
            chain = Some(sb.chains.id(table, "OUTPUT")?);
            restriction = Restriction::OUTPUT;
        }
        let dest_fw = dest == fw;
        let dest_fw_q = dest.starts_with(&format!("{}:", fw));
        if dest_fw || dest_fw_q {
            if raw {
                return Err(sb.err(crate::diag::ErrorKind::InvalidValue, "$FW may not be specified as the destination of a NOTRACK or DROP rule"));
            }
            chain = Some(sb.chains.id(Table::Filter, "INPUT")?);
            dest = if dest_fw { String::new() } else { dest[fw.len() + 1..].to_string() };
            restriction = Restriction::INPUT;
        }
        let chain = match chain {
            Some(c) => c,
            None => sb.chains.id(table, "FORWARD")?,
        };
        let disposition = target.clone();
        if target == "NOTRACK" && sb.cx.cfg.caps.feature(Cap::CtTarget) {
            target = "CT --notrack".into();
        }
        if !(restriction == Restriction::OUTPUT && target == "ACCEPT" && absent) {
            for proto in split_column_list(protos.as_deref(), "Protocol")? {
                let rule = sb.do_iproto(proto.as_deref(), ports.as_deref(), sports.as_deref())?;
                let exceptionrule = sb.do_iproto(proto.as_deref(), None, None)?;
                sb.expand_rule(ExpandArgs {
                    chain,
                    restriction,
                    prerule: Vec::new(),
                    rule,
                    source: Some(source.clone()),
                    dest: Some(dest.clone()),
                    origdest: None,
                    target: target.clone(),
                    loglevel: String::new(),
                    disposition: disposition.clone(),
                    exceptionrule,
                    usergenerated: false,
                    logname: String::new(),
                    device: String::new(),
                    classid: String::new(),
                })?;
            }
        } else {
            sb.warn("Redundant OUTPUT rule ignored because ADMINISABSENTMINDED=Yes");
        }
    }
    Ok(result)
}

const STOP_PART1: &str = "            case $COMMAND in
\t        start)
\t            mylogger daemon.err \"ERROR:$g_product start failed\"
\t            ;;
\t        reload)
\t            mylogger daemon.err \"ERROR:$g_product reload failed\"
\t            ;;
                enable)
                    mylogger daemon.err \"ERROR:$g_product 'enable $g_interface' failed\"
                    ;;
            esac

            if [ \"$RESTOREFILE\" = NONE ]; then
                COMMAND=clear
                clear_firewall
                echo \"$g_product Cleared\"

\t        kill $$
\t        exit 2
            else
\t        g_restorepath=${VARDIR}/$RESTOREFILE

\t        if [ -x $g_restorepath ]; then
\t\t    echo Restoring ${g_product:=shorewallng}...

                    g_recovering=Yes

\t\t    if run_it $g_restorepath restore; then
\t\t        echo \"$g_product restored from $g_restorepath\"
\t\t        set_state \"Restored from $g_restorepath\"
\t\t    else
\t\t        set_state \"Unknown\"
\t\t    fi

\t            kill $$
\t            exit 2
\t        fi
            fi
\t    ;;
    esac

    if [ -n \"$g_stopping\" ]; then
        kill $$
        exit 1
    fi

    set_state \"Stopping\"

    g_stopping=\"Yes\"

    deletechain shorewallng

    run_stop_exit

    #
    # Enable automatic helper association on kernel 3.5.0 and later
    #
    if [ $COMMAND = clear -a -f /proc/sys/net/netfilter/nf_conntrack_helper ]; then
        echo 1 > /proc/sys/net/netfilter/nf_conntrack_helper
    fi
";

fn compile_updown(ctx: &mut Ctx, rs: &RuleSet, w: &mut Writer) -> Result<()> {
    w.emit("\n#\n# Handle the \"up\" and \"down\" commands\n#\nupdown() # $1 = interface\n{");
    w.push_indent();
    w.emit_all(&["local state", "state=cleared", ""]);
    w.emit("progress_message3 \"$g_product $COMMAND triggered by $1\"");
    w.emit("");
    w.emit(if ctx.family == Family::Ipv4 { "if shorewallng_is_started; then" } else { "if shorewallng6_is_started; then" });
    w.emit_all(&[
        "    state=started",
        "elif [ -f ${VARDIR}/state ]; then",
        "    case \"$(cat ${VARDIR}/state)\" in",
        "        Stopped*)",
        "            state=stopped",
        "            ;;",
        "        Cleared*)",
        "            ;;",
        "        *)",
        "            state=unknown",
        "            ;;",
        "    esac",
        "else",
        "    state=unknown",
        "fi",
        "",
    ]);
    w.emit("case $1 in");
    w.push_indent();
    let ignore = ctx.zones.find_interfaces_by_option("ignore", true);
    if !ignore.is_empty() {
        let mut v = Vec::new();
        for i in &ignore {
            v.push(ctx.zones.get_physical(i)?);
        }
        w.emit_all(&[&format!("{})", v.join("|").replace('+', "*")), "    progress_message3 \"$COMMAND on interface $1 ignored\"", "    exit 0", "    ;;"]);
    }
    providers::updown_providers(ctx, rs, w);
    let required = ctx.zones.find_interfaces_by_option("required", false);
    if !required.is_empty() {
        let mut v = Vec::new();
        for i in &required {
            v.push(ctx.zones.get_physical(i)?);
        }
        let joined = v.join("|");
        let wildcard = joined.contains('+');
        w.emit_all(&[&format!("{})", joined.replace('+', "*")), "    if [ \"$COMMAND\" = up ]; then"]);
        if wildcard {
            w.emit_all(&["        if [ \"$state\" = started ]; then", "            COMMAND=reload", "        else", "            COMMAND=start", "        fi"]);
        } else {
            w.emit("        COMMAND=start");
        }
        w.emit_all(&["        progress_message3 \"$g_product attempting $COMMAND\"", "        detect_configuration", "        define_firewall", "    else"]);
        w.push_indent();
        if wildcard {
            w.emit_all(&["    if [ \"$state\" = started ]; then", "        progress_message3 \"$g_product attempting reload\"", "        COMMAND=reload", "        detect_configuration", "        define_firewall", "    fi"]);
        } else {
            w.emit_all(&["    COMMAND=stop", "    progress_message3 \"$g_product attempting stop\"", "    detect_configuration", "    stop_firewall"]);
        }
        w.pop_indent();
        w.emit_all(&["    fi", "    ;;"]);
    }
    providers::updown_optional_plain(ctx, rs, w)?;
    let plain = all_plain_interfaces(ctx, rs)?;
    if !plain.is_empty() {
        w.emit_all(&[
            &format!("{})", plain.join("|").replace('+', "*")),
            "    case $state in",
            "        started)",
            "            COMMAND=reload",
            "            progress_message3 \"$g_product attempting reload\"",
            "            detect_configuration",
            "            define_firewall",
            "            ;;",
            "        *)",
            "            progress_message3 \"$COMMAND on interface $1 ignored\"",
            "            ;;",
            "    esac",
        ]);
    }
    w.pop_indent();
    w.emit("esac");
    w.pop_indent();
    w.emit_all(&["}", ""]);
    Ok(())
}

fn all_plain_interfaces(ctx: &Ctx, rs: &RuleSet) -> Result<Vec<String>> {
    let mut plain1 = Vec::new();
    for n in ctx.zones.all_interfaces() {
        let i = &ctx.zones.interfaces[&n];
        if n == "%vserver%" {
            continue;
        }
        let is_plain = i.bridge == i.name && !(i.opt("required") != 0 || rs.prov.iface_optional(i) || i.opt("ignore") != 0);
        if is_plain {
            plain1.push(ctx.zones.get_physical(&n)?);
        }
    }
    let (mut plain2, mut wild1, mut wild2) = (Vec::new(), Vec::new(), Vec::new());
    for p in plain1 {
        if let Some(stem) = p.strip_suffix('+') {
            if p == "+" {
                return Ok(vec!["+".into()]);
            }
            wild2.push(stem.to_string());
            wild1.push(p);
        } else {
            plain2.push(p);
        }
    }
    if wild1.is_empty() {
        return Ok(plain2);
    }
    let mut out: Vec<String> = plain2.into_iter().filter(|n| !wild2.iter().any(|w| n.starts_with(w.as_str()))).collect();
    out.extend(wild1);
    Ok(out)
}

fn compile_info_command(ctx: &Ctx, w: &mut Writer) {
    w.emit(&format!("\n\n#\n# Echo the date and time when this script was compiled along with the shorewallng version\n#\ninfo_command() {{\n    echo \"compiled {} by shorewallng version {}\"\n}}\n", ctx.compiletime, crate::VERSION));
}

#[cfg(test)]
mod tests {
    use super::{LIB_COMMON, PROG_FOOTER};
    use crate::compiler::tests_support::case_ctx;

    fn script(case: &str) -> String {
        let mut ctx = case_ctx(case);
        ctx.cfg_mut().opts.command = crate::options::Command::Compile;
        crate::compiler::compile_to_script(&mut ctx).unwrap()
    }

    /// Outside `--test` every time stamp is the compile context's local
    /// time, taken once from the system clock.
    #[test]
    fn time_stamps_use_the_compile_time() {
        const T: &str = "Fri Jan 15 08:00:00 2027"; // FakeSystem's local time
        let mut ctx = case_ctx("v4-arprules");
        assert_eq!(ctx.compiletime, T);
        ctx.cfg_mut().opts.command = crate::options::Command::Compile;
        ctx.cfg_mut().opts.test = false;
        let s = crate::compiler::compile_to_script(&mut ctx).unwrap();
        assert!(s.contains(&format!("\n# Compiled firewall script generated by shorewallng {} - {}\n", crate::VERSION, T)), "header");
        // setup_netfilter, the stop ruleset and setup_arptables
        assert_eq!(s.matches(&format!("\n# Generated by shorewallng {} - {}\n", crate::VERSION, T)).count(), 3);
        assert!(s.contains(&format!("echo \"compiled {} by shorewallng version {}\"", T, crate::VERSION)), "info_command");
        let mut ctx = case_ctx("v4-arprules");
        ctx.cfg_mut().opts.test = false;
        let p = crate::compiler::compile_to_preview(&mut ctx).unwrap();
        assert!(p.contains(&format!("\n# Generated by shorewallng {} - {}\n", crate::VERSION, T)), "arptables preview");
    }

    /// With `--test` neither the script nor the preview has a time stamp.
    #[test]
    fn test_output_has_no_time_stamps() {
        let s = script("v4-arprules");
        assert!(!s.contains("# Generated by"), "script");
        assert!(!s.contains("Fri Jan 15"), "script");
        let mut ctx = case_ctx("v4-arprules");
        let p = crate::compiler::compile_to_preview(&mut ctx).unwrap();
        assert!(!p.contains("# Generated by"), "preview");
        assert!(!p.contains("Fri Jan 15"), "preview");
    }

    /// lib.runtime as a script of the family gets it.
    fn runtime_library(ipv4: bool) -> String {
        let mut w = crate::script::writer::Writer::new();
        w.copy(super::LIB_RUNTIME, ipv4).unwrap();
        w.out
    }

    /// Run `body` after the library of the family in `sh` and `busybox
    /// ash`, in the directory `d`; standard output of each shell that ran.
    fn run_with_library(ipv4: bool, d: &std::path::Path, body: &str) -> Vec<(&'static str, String)> {
        let script = format!("{}\nD={}\n{}", runtime_library(ipv4), d.display(), body);
        let mut outs = Vec::new();
        for shell in ["sh", "busybox"] {
            let args: &[&str] = if shell == "busybox" { &["ash", "-c", &script] } else { &["-c", &script] };
            let o = match std::process::Command::new(shell).args(args).current_dir(d).output() {
                Ok(o) => o,
                Err(e) => {
                    eprintln!("{} not run: {}", shell, e);
                    continue;
                }
            };
            assert!(o.status.success(), "{}: {}", shell, String::from_utf8_lossy(&o.stderr));
            outs.push((shell, String::from_utf8_lossy(&o.stdout).into_owned()));
        }
        outs
    }

    /// The gateway that detect_gateway finds is an address of the family,
    /// or nothing: a source that gives anything else is skipped for the
    /// next. dhcpcd's info file is read, never run.
    #[test]
    fn library_detects_only_address_gateways() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        std::fs::create_dir_all(d.join("dhcpcd")).unwrap();
        std::fs::create_dir_all(d.join("dhcp")).unwrap();
        let stubs = "VARLIB=$D; g_family=4; IP=ipstub; mywhich() { return 1; }\n\
                     run_findgw_exit() { cat $D/findgw 2> /dev/null; }\n\
                     ipstub() { case \"$*\" in \"-4 route list dev eth0\") cat $D/route 2> /dev/null;; esac; }\n\
                     try() { rm -f $D/findgw $D/route $D/dhcpcd/* $D/dhcp/*; \"$@\"; echo \"[$(detect_gateway eth0)]\"; }\n";
        let body = format!(
            "{stubs}\
             for a in 192.0.2.1 0.0.0.0 255.255.255.255 010.1.1.1 256.1.1.1 1.2.3 1.2.3.4.5 '' ' 1.2.3.4' 1.2.3.4x a.b.c.d 1..2.3 .1.2.3 1.2.3.4. 1234.1.1.1 '1.2.3.*' '$(touch pwned)'; do valid_gateway \"$a\" && echo \"yes $a\"; done\n\
             try true\n\
             try eval \"echo GATEWAYS=\\\"'192.0.2.1,192.0.2.2'\\\" > $D/dhcpcd/dhcpcd-eth0.info\"\n\
             try eval \"echo 'GATEWAYS=\\$(touch $D/pwned)' > $D/dhcpcd/dhcpcd-eth0.info\"\n\
             try eval \"echo 'GATEWAYS=192.0.2.3;touch $D/pwned' > $D/dhcpcd/dhcpcd-eth0.info; echo 'default via 192.0.2.4 dev eth0' > $D/route\"\n\
             try eval \"echo '192.0.2.5; touch $D/pwned' > $D/findgw; echo '  option routers 192.0.2.6;' > $D/dhcp/dhclient-eth0.lease\"\n\
             try eval \"echo '  option routers 192.0.2.7,192.0.2.8;' > $D/dhcp/dhclient-eth0.lease\"\n\
             try eval \"echo 'default via 192.0.2.9\\$(touch\\ $D/pwned) dev eth0' > $D/route\"\n\
             try eval \"echo 192.0.2.10 > $D/findgw\"\n\
             [ -e $D/pwned ] && echo PWNED; true\n"
        );
        for (shell, out) in run_with_library(true, d, &body) {
            assert_eq!(out, "yes 192.0.2.1\nyes 0.0.0.0\nyes 255.255.255.255\nyes 010.1.1.1\n[]\n[192.0.2.1]\n[]\n[192.0.2.4]\n[192.0.2.6]\n[]\n[]\n[192.0.2.10]\n", "{}", shell);
        }
        // IPv6
        let stubs = "IP=ipstub\nipstub() { case \"$*\" in \"-6 route list dev eth0\") cat $D/route 2> /dev/null;; esac; }\n";
        let body = format!(
            "{stubs}\
             for a in fe80::1 2001:db8::1 ::ffff:192.0.2.1 FE80::A 1234 '' 'fe80::1;x' 'fe80::1 x' 'fe80::%eth0' g::1; do valid_gateway \"$a\" && echo \"yes $a\"; done\n\
             echo 'default via fe80::1 dev eth0 metric 1024' > $D/route; echo \"[$(detect_gateway eth0)]\"\n\
             echo 'default via fe80::1;touch\\ $D/pwned dev eth0' > $D/route; echo \"[$(detect_gateway eth0)]\"\n\
             [ -e $D/pwned ] && echo PWNED; true\n"
        );
        for (shell, out) in run_with_library(false, d, &body) {
            assert_eq!(out, "yes fe80::1\nyes 2001:db8::1\nyes ::ffff:192.0.2.1\nyes FE80::A\n[fe80::1]\n[]\n", "{}", shell);
        }
    }

    /// Run `script` in `sh` and `busybox ash`, each in a new directory
    /// `<d>/<shell>`; the shell, that directory, and the standard output
    /// and error of each shell that ran.
    fn run_in_shells(d: &std::path::Path, script: &str) -> Vec<(&'static str, std::path::PathBuf, String, String)> {
        let mut outs = Vec::new();
        for shell in ["sh", "busybox"] {
            let args: &[&str] = if shell == "busybox" { &["ash", "-c", script] } else { &["-c", script] };
            let d = d.join(shell);
            std::fs::create_dir(&d).unwrap();
            match std::process::Command::new(shell).args(args).current_dir(&d).output() {
                Ok(o) => outs.push((shell, d, String::from_utf8_lossy(&o.stdout).into_owned(), String::from_utf8_lossy(&o.stderr).into_owned())),
                Err(e) => eprintln!("{} not run: {}", shell, e),
            }
        }
        outs
    }

    /// lib.common's mutex_on (without busybox lock or procmail's lockfile)
    /// refuses a lock file that is a symbolic link, dangling or not, and
    /// leaves what it names alone; it makes a missing lock directory for
    /// its owner alone, creates the lock file with its PID, and fails
    /// (status 2) while another live process holds the lock (checked in
    /// `sh` only: the lock is judged stale with `ps --pid`, which the ps
    /// applet that busybox ash may run does not have).
    #[test]
    fn library_lock_never_follows_a_link() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        let body = r#"
D=$(pwd)
mylogger() { echo "LOGGED $*"; }
mywhich() { return 1; }
COMMAND=start; g_product=shorewallng; MUTEX_TIMEOUT=1
try() { ( LOCKFILE=$1; mutex_on; echo "held $(cat $1)"; mutex_off; [ -e $1 ] && echo left ); echo "status $?"; }
echo keep > $D/target
ln -s $D/target $D/link
try $D/link
cat $D/target
ln -s $D/missing $D/dangling
try $D/dangling
[ -e $D/missing ] && echo created
try $D/a/b/lock 2>&1 | sed "s/held [0-9]*$/held PID/"
stat -c %a $D/a/b
[ ${D##*/} = sh ] || exit 0
sleep 5 & echo $! > $D/busy
try $D/busy
kill %1
"#;
        let script = format!("{}\n{}", LIB_COMMON, body);
        for (shell, d, out, err) in run_in_shells(d, &script) {
            let busy = if shell == "sh" { format!("LOGGED daemon.err ERROR:shorewallng start failed:Can't lock {}/busy\nstatus 2\n", d.display()) } else { String::new() };
            assert_eq!(
                out,
                format!(
                    "LOGGED daemon.err ERROR:shorewallng start failed:Can't lock {0}/link: it is a symbolic link\nstatus 2\nkeep\n\
                     LOGGED daemon.err ERROR:shorewallng start failed:Can't lock {0}/dangling: it is a symbolic link\nstatus 2\n\
                     held PID\nstatus 1\n700\n{1}",
                    d.display(),
                    busy
                ),
                "{}: {}",
                shell,
                err
            );
            assert!(err.contains(&format!("ERROR: Can't lock {}/link: it is a symbolic link", d.display())), "{}: {}", shell, err);
        }
    }

    /// prog.footer's touch_subsyslock creates SUBSYSLOCK, but not through a
    /// symbolic link (it warns instead).
    #[test]
    fn subsyslock_never_follows_a_link() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        let start = PROG_FOOTER.find("touch_subsyslock() {").unwrap();
        let len = PROG_FOOTER[start..].find("\n}\n").unwrap() + 3;
        let body = r#"
D=$(pwd)
error_message() { echo "$@" >&2; }
ln -s $D/victim $D/link
SUBSYSLOCK=$D/link touch_subsyslock
[ -e $D/victim ] && echo created
SUBSYSLOCK=$D/subsys touch_subsyslock
[ -f $D/subsys ] && echo subsys
"#;
        let script = format!("{}\n{}", &PROG_FOOTER[start..start + len], body);
        for (shell, d, out, err) in run_in_shells(d, &script) {
            assert_eq!(out, "subsys\n", "{}: {}", shell, err);
            assert_eq!(err, format!("WARNING: {}/link is a symbolic link; it was not created\n", d.display()), "{}", shell);
        }
    }

    #[test]
    fn script_has_every_function_and_the_footer() {
        let s = script("v4-one-interface-opt0");
        for f in ["setup_common_rules() {", "initialize()", "detect_configuration()", "setup_netfilter()", "define_firewall() {", "stop_firewall() {", "updown() # $1 = interface"] {
            assert!(s.contains(f), "missing {}", f);
        }
        assert!(s.starts_with("#!/bin/sh\n"));
        assert!(s.trim_end().ends_with("exit $status"));
        assert!(!s.contains("?if"));
        // --test: no digest, no version, no info command
        assert!(s.contains("g_sha1sum1=\n"));
        assert!(!s.contains("SHOREWALLNG_VERSION=\""));
        assert!(!s.contains("info_command() {"));
    }

    #[test]
    fn ipv6_script_uses_the_ipv6_variants() {
        let s = script("v6-one-interface");
        assert!(s.contains("g_family=6"));
        assert!(s.contains("ALL_ACASTS=\"$(get_all_acasts)\""));
        assert!(s.contains(":AllowICMPs - [0:0]"));
        assert!(s.contains("shorewallng6_is_started; then"));
    }

    #[test]
    fn wildcard_interface_gives_star_in_updown() {
        let s = script("v4-Universal-opt0");
        assert!(s.contains("\t*)\n\t    case $state in"), "{}", &s[s.len() - 2500..]);
    }

    #[test]
    fn stoppedrules_drop_goes_to_the_raw_table() {
        let d = tempfile::tempdir().unwrap();
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/cases/v4-two-interfaces/config");
        crate::compiler::tests_support::copy_config(&src, d.path());
        std::fs::write(d.path().join("stoppedrules"), "DROP\t-\t-\ttcp\t22\n").unwrap();
        let mut ctx = case_ctx("v4-two-interfaces");
        ctx.cfg_mut().opts.directory = Some(d.path().to_path_buf());
        ctx.cfg_mut().opts.command = crate::options::Command::Compile;
        let s = crate::compiler::compile_to_script(&mut ctx).unwrap();
        let stop = &s[s.find("stop_firewall()").unwrap()..];
        assert!(stop.contains("*raw\n") && stop.contains("-A PREROUTING -p 6 --dport 22 -j DROP\n"), "{}", stop);
    }

    #[test]
    fn user_exit_files_are_copied() {
        let d = tempfile::tempdir().unwrap();
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/cases/v4-one-interface/config");
        crate::compiler::tests_support::copy_config(&src, d.path());
        std::fs::write(d.path().join("start"), "echo hi\n").unwrap();
        let mut ctx = case_ctx("v4-one-interface");
        ctx.cfg_mut().opts.directory = Some(d.path().to_path_buf());
        ctx.cfg_mut().opts.command = crate::options::Command::Compile;
        let s = crate::compiler::compile_to_script(&mut ctx).unwrap();
        assert!(s.contains("run_start_exit() {\n\n    progress_message2 Processing ") && s.contains("start ...\n\n    echo hi\n"), "{}", s);
    }

    #[test]
    fn writing_the_script_sets_mode_and_digest() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let mut ctx = case_ctx("v4-one-interface");
        ctx.cfg_mut().opts.test = false;
        let out = d.path().join("fw");
        crate::compiler::write_script(&mut ctx, &out, "a\ng_sha1sum1=\ng_sha1sum2=\n").unwrap();
        assert_eq!(std::fs::metadata(&out).unwrap().permissions().mode() & 0o777, 0o700);
        let t = std::fs::read_to_string(&out).unwrap();
        assert!(t.contains("g_sha1sum1=sha-lh-") && t.contains("g_sha1sum2=sha-rh-"), "{}", t);
        // an existing non-executable file is not overwritten
        let other = d.path().join("data");
        std::fs::write(&other, "x").unwrap();
        assert!(crate::compiler::write_script(&mut ctx, &other, "y").is_err());
    }
}
