// SPDX-License-Identifier: GPL-2.0-or-later
//! The parts of the firewall script that differ for the nftables back end.
//! The script stage (`crate::script::gen`) writes the script of both back
//! ends and calls these where the iptables script runs iptables:
//!
//! * `initialize` finds `nft` (the NFT option, else `nft` from PATH) and
//!   sets `g_nftable`, the family and name of shorewallng's table,
//!   `g_nftfamilies`, the nftables families whose tables a load replaces
//!   (`ip` and `arp` for IPv4, `ip6` for IPv6), and `g_nftdocker` with
//!   DOCKER=Yes; the script does not need iptables.
//! * `setup_netfilter` writes the ruleset to `${VARDIR}/.nft-input` and
//!   loads it with `$NFT -f`: one transaction that deletes every table of
//!   those families (`delete_family_tables` lists them when the script
//!   runs; with DOCKER=Yes the tables of iptables-nft and those named
//!   `docker*` stay) and adds shorewallng's table again with its sets,
//!   chains and rules. A ruleset that nft refuses changes nothing; the
//!   script then stops the firewall as the iptables script does. Tables of
//!   the other address family and `inet`, `bridge` and `netdev` tables are
//!   never touched.
//! * `stop_firewall` loads the stopped ruleset (the stoppedrules file and
//!   the rules that always come with it) the same way, from
//!   `${VARDIR}/.nft-stop-input`; `clear_firewall` stops, then deletes the
//!   same tables and shorewallng's in one more transaction.
//! * An empty chain in the table ([`STARTED_CHAIN`]) says that the firewall
//!   is started: `define_firewall` deletes it first and adds it once the
//!   ruleset is loaded; `stop_firewall` deletes it. The state and the time
//!   of the last start are in `${VARDIR}/state` and `${VARDIR}/restarted`,
//!   as with the iptables back end.
//!
//! * `reload` saves the rules that miniupnpd added to the UPnP chains
//!   (`UPnP`, `forwardUPnP`, and with MINIUPNPD=Yes
//!   `MINIUPNPD-POSTROUTING`) as nft commands, and the load puts them back
//!   in the same transaction; `start` and `restart` begin with the chains
//!   empty, as with the iptables back end.
//! * The rules of the dynamic blacklist chain (`dynamic`, the chain form of
//!   DYNAMIC_BLACKLIST) are saved as nft commands to `${VARDIR}/.nft-dynamic`
//!   before every load and by `stop` and `clear` while the chain is in the
//!   table, and every load puts them back, so they survive `reload`,
//!   `restart` and `stop`/`start`. The rules that accept (those of the
//!   `open` command) are not saved, as with the iptables back end
//!   (`save_nft_dynamic`).
//! * With DOCKER=Yes, Docker's rules stay in Docker's own tables; the
//!   script finds Docker's chains there (`docker_chain_exists`) to decide
//!   whether to accept the traffic of Docker's bridge.
//!
//! * The sets of the configuration are sets of the table. A load (and the
//!   stopped ruleset) carries the elements of the dynamic blacklist set,
//!   of the dynamic zones' sets and of the sets that SAVE_IPSETS names over
//!   from the table it replaces: `save_nft_sets` writes them to a file that
//!   the input includes. When the load fails with them (a set's type
//!   changed), it is loaded again without them, with a warning.
//!
//! `lib.nftables` holds the run-time functions: the started test, adding
//! and deleting the started chain, `clear_firewall` (which deletes the
//! table), loading an input and naming the configuration lines of the
//! rules nft refused, restoring a saved table, telling a script of this
//! back end, saving a chain's rules and the elements of sets, finding Docker's chains, the check of
//! run-time address and port values, resetting the counters
//! (`reset_command`), and `distribute_load`, which shares
//! the new connections among the providers with the `load` option by
//! rewriting their chains (`mangle/.t<provider>`) with `numgen random`.
//!
//! * The loads go through `nft_load`, which shows nft's messages and, for
//!   each line of the input that nft refused, the configuration line of its
//!   rule: the input has an origin comment before the rules of each line
//!   (`super::load`). `-D` has no effect.
//! * `restore` loads the table that the CLI's `save` wrote with `nft list
//!   table` (`<restore file>-nft`) in one transaction that deletes the
//!   same tables as a load (`restore_nft_table`). After a failure, the
//!   script restores RESTOREFILE only when it is a script of this back end
//!   (`nft_script`).
//! * `save_ipsets` (the `savesets` command, and `stop`) writes the elements
//!   of the carried sets as nft commands; with SAVE_IPSETS, `start` takes
//!   the carried elements from `${VARDIR}/ipsets.save` when it is there, so
//!   that they survive a reboot.
//! * `reset` zeroes the counters of the table's rules and named counters,
//!   or of the rules of the chains it names (by their names in the table),
//!   with `nft reset` ([`prog_footer`], `reset_command`).
//!
//! The script says in its header that it was compiled for this back end
//! ([`crate::backend::NFTABLES_HEADER`]).

use super::{family_name, generated_by, load, names::chain_name, names::set_name, Input, TABLE};
use crate::chains::heredoc::Load;
use crate::chains::Table;
use crate::context::Ctx;
use crate::diag::{Error, ErrorKind, Result};
use crate::config::values::SaveIpsets;
use crate::rules::sets::SetDecl;
use crate::ruleset::{RuleBuilder, RuleSet};
use crate::script::quote::dq_literal;
use crate::script::writer::Writer;

/// The name of the empty chain that says that the firewall is started (the
/// iptables back end's chain `shorewallng`), as it is named in the table.
pub fn started_chain() -> String {
    chain_name(Table::Filter, STARTED_CHAIN)
}

/// The chain that says that the firewall is started, by its iptables name.
pub const STARTED_CHAIN: &str = crate::backend::STARTED_CHAIN;

/// What the script of this back end cannot do yet, as an error.
fn not_yet(what: &str) -> Error {
    Error::config(ErrorKind::Unsupported, format!("Not yet supported by the nftables back end (BACKEND=nftables): {}; set BACKEND=iptables to compile this configuration", what), None)
}

/// The settings that the script of this back end does not handle yet.
pub fn check(rs: &RuleSet) -> Result<()> {
    // distribute_load (lib.nftables) names a provider's chain as the writer
    // does for a name of ASCII letters, digits and underscores
    if let Some(p) = rs.prov.load_providers.iter().find(|p| chain_name(Table::Mangle, &format!("~{}", p)) != format!("mangle/.t{}", p)) {
        return Err(not_yet(&format!("the load option of the provider {}", p)));
    }
    Ok(())
}

/// `save_ipsets` and `load_ipsets`, which the script of the iptables back
/// end has for the ipsets. The sets are in the table, whose loads carry
/// their elements over; `save_ipsets [file]` writes the elements of the
/// sets that a load carries over as nft commands (the `savesets` command,
/// and `stop`, to `${VARDIR}/ipsets.save`), which a `start` loads in their
/// place when SAVE_IPSETS is set ([`setup_netfilter`]), as across a reboot.
/// `load_ipsets` does nothing.
pub fn ipset_functions(sets: &[SetDecl], w: &mut Writer) {
    let carried = carried_sets(sets);
    if carried.is_empty() {
        w.emit_all(&["#\n# The sets are in shorewallng's table, whose loads carry their elements over\n#", "save_ipsets() {\n    true\n}\n"]);
    } else {
        w.emit_all(&[
            "#\n# Save the elements of the sets that a load carries over, as nft commands\n#",
            &format!("save_ipsets() {{\n    save_nft_sets ${{1:-${{VARDIR}}/save.ipsets}} {}\n}}\n", carried.join(" ")),
        ]);
    }
    w.emit("load_ipsets() {\n    true\n}\n");
}

/// The names in the table of the sets whose elements a load carries over.
fn carried_sets(sets: &[SetDecl]) -> Vec<String> {
    sets.iter().filter(|d| d.carried).map(|d| set_name(&d.name)).collect()
}

/// `stop_firewall`, at its end: save the elements of the sets that a load
/// carries over to `${VARDIR}/ipsets.save`, as the iptables script saves
/// the ipsets.
pub fn stop_saves_sets(sets: &[SetDecl], w: &mut Writer) {
    if !carried_sets(sets).is_empty() {
        w.emit_all(&["", "    save_ipsets ${VARDIR}/ipsets.save"]);
    }
}

/// `initialize`: the nft program and the table.
pub fn chain_variables(ctx: &Ctx, w: &mut Writer) {
    let nft = ctx.cfg.conf.nft.as_str();
    if nft.contains('/') {
        w.emit_literal(&format!("NFT={}", dq_literal(nft)));
        w.emit("[ -x \"$NFT\" ] || startup_error \"NFT=$NFT does not exist or is not executable\"");
    } else {
        let name = if nft.is_empty() { "nft" } else { nft };
        w.emit_literal(&format!("NFT=$(mywhich {})", dq_literal(name)));
        w.emit("[ -n \"$NFT\" -a -x \"$NFT\" ] || startup_error \"Can't find nft executable\"");
    }
    w.emit(&format!("g_nftable=\"{} {}\"", family_name(ctx.family), TABLE));
    w.emit(match ctx.family {
        crate::family::Family::Ipv4 => "g_nftfamilies=\"ip arp\"",
        crate::family::Family::Ipv6 => "g_nftfamilies=ip6",
    });
    if ctx.cfg.conf.docker {
        w.emit("g_nftdocker=Yes");
    }
}

/// Before the input is written: save the elements of the sets whose
/// elements a load carries over (see `crate::rules::sets`) from the table
/// that is there to `file`, which the input includes. With `saved`, a
/// `start` takes them from `${VARDIR}/ipsets.save` instead when it is
/// there (SAVE_IPSETS; the file that `stop` and `savesets` write). Whether
/// there are any.
fn save_carried_sets(sets: &[SetDecl], file: &str, saved: bool, w: &mut Writer) -> bool {
    let carried = carried_sets(sets);
    if carried.is_empty() {
        return false;
    }
    let save = format!("save_nft_sets {} {}", file, carried.join(" "));
    if saved {
        w.emit_all(&["if [ \"$COMMAND\" = start -a -f ${VARDIR}/ipsets.save ]; then", &format!("    cp -f ${{VARDIR}}/ipsets.save {}", file), "else", &format!("    {}", save), "fi"]);
    } else {
        w.emit(&save);
    }
    true
}

/// Load `input` with nft. When the elements carried over in `carried` (a
/// file that the input includes) make the load fail, as when a set's type
/// changed, load it again without them; `fail` is the command for a
/// failure.
fn run_nft_input(input: &str, carried: Option<&str>, fail: &str, w: &mut Writer) {
    w.emit_all(&["", &format!("progress_message2 \"Running $NFT -f {}...\"", input), "", &format!("if ! nft_load {}; then", input)]);
    if let Some(file) = carried {
        w.emit_all(&[
            &format!("    if [ -s {} ]; then", file),
            "        error_message \"WARNING: The elements of the sets could not be carried over; loading without them\"",
            &format!("        : > {}", file),
            &format!("        nft_load {} || {}", input, fail),
            "    else",
            &format!("        {}", fail),
            "    fi",
        ]);
    } else {
        w.emit(&format!("    {}", fail));
    }
    w.emit("fi");
}

/// The file of the elements that `setup_netfilter` carries over.
const CARRIED: &str = "${VARDIR}/.nft-sets";

/// The file of the elements that the stopped ruleset carries over.
const STOP_CARRIED: &str = "${VARDIR}/.nft-stop-sets";

/// `setup_netfilter`: write the ruleset and load it.
pub fn setup_netfilter(ctx: &mut Ctx, rs: &RuleSet, w: &mut Writer) -> Result<()> {
    w.emit("#\n# Create the input to nft and pass that input to it\n#\nsetup_netfilter()\n{");
    w.push_indent();
    w.save_progress_message("Preparing nft input...");
    let saved = ctx.cfg.conf.save_ipsets != SaveIpsets::No || !ctx.cfg.conf.globals.saved_ipsets.is_empty();
    let carry = save_carried_sets(&rs.ms.sets, CARRIED, saved, w).then_some(CARRIED);
    w.emit("exec 3>${VARDIR}/.nft-input");
    let mut l = Load::new(&mut *w);
    l.enter_cat();
    generated_by(&mut l, ctx.cfg.opts.test, &ctx.compiletime);
    load(&mut l, &ctx.cfg, Input::of(rs), carry, true)?;
    let w = l.into_sink();
    w.emit("exec 3>&-");
    run_nft_input("${VARDIR}/.nft-input", carry, "fatal_error \"nft Failed. Input is in ${VARDIR}/.nft-input\"", w);
    w.pop_indent();
    w.emit("}\n");
    Ok(())
}

/// The file of the rules of the dynamic blacklist chain, as nft commands.
pub const DYNAMIC_FILE: &str = "${VARDIR}/.nft-dynamic";

/// The command of the load that puts back the rules of the dynamic
/// blacklist chain (in the place of `crate::rules::common::DYNAMIC_RULES`).
pub fn dynamic_rules() -> String {
    format!("[ -f {f} ] && cat {f} >&3", f = DYNAMIC_FILE)
}

/// Save the rules of the dynamic blacklist chain, when it is in the table.
fn save_dynamic_chain(indent: &str, w: &mut Writer) {
    let chain = chain_name(Table::Filter, "dynamic");
    w.emit(&format!("{i}qt $NFT list chain $g_nftable {c} && save_nft_dynamic {c} {f}", i = indent, c = chain, f = DYNAMIC_FILE));
}

/// `define_firewall`, before the ruleset is loaded: save the rules of the
/// dynamic blacklist chain (when the configuration has the chain); on
/// `reload`, save the rules of the UPnP chains as nft commands, which the
/// load puts back (`crate::rules::common::UPNP_RULES` and the others);
/// else start them empty.
pub fn save_dynamic_chains(ctx: &Ctx, rs: &RuleSet, w: &mut Writer) {
    if rs.chains.find(Table::Filter, "dynamic").is_some() {
        save_dynamic_chain("", w);
    }
    let mut saved = vec![(chain_name(Table::Nat, "UPnP"), "UPnP"), (chain_name(Table::Filter, "forwardUPnP"), "forwardUPnP")];
    if ctx.cfg.conf.miniupnpd {
        saved.push((chain_name(Table::Nat, "MINIUPNPD-POSTROUTING"), "MINIUPNPD-POSTROUTING"));
    }
    w.emit("if [ \"$COMMAND\" = reload ]; then");
    for (chain, file) in &saved {
        w.emit(&format!("    save_nft_chain {} ${{VARDIR}}/.{}", chain, file));
    }
    w.emit("else");
    for (_, file) in &saved {
        w.emit(&format!("    rm -f ${{VARDIR}}/.{}", file));
    }
    w.emit("fi\n");
}

/// `initialize` with DOCKER=Yes: which of Docker's chains are there, in
/// Docker's own tables.
pub fn docker_variables(w: &mut Writer) {
    w.emit("");
    for (test, variable) in [
        ("docker_chain_exists DOCKER nat && docker_chain_exists DOCKER", "g_docker"),
        ("docker_chain_exists DOCKER-INGRESS", "g_dockeringress"),
        ("docker_chain_exists DOCKER-USER", "g_dockeruser"),
        ("docker_chain_exists DOCKER-ISOLATION", "g_dockeriso"),
        ("docker_chain_exists DOCKER-ISOLATION-STAGE-1", "g_dockerisostage"),
    ] {
        w.emit(&format!("if {}; then {}=Yes; fi", test, variable));
    }
}

/// `define_firewall`, before anything changes: the firewall is no longer
/// started.
pub fn delete_started_chain(w: &mut Writer) {
    w.emit("delete_started_chain");
}

/// `define_firewall`, once the ruleset is loaded: the firewall is started.
pub fn add_started_chain(w: &mut Writer) {
    w.emit_all(&["    add_started_chain", ""]);
}

/// The `restore` branch of `define_firewall`, up to the part shared with
/// the iptables script: load the table that `save` wrote to the file
/// `<restore file>-nft` (`restore_nft_table` in lib.nftables).
pub fn restore(w: &mut Writer) {
    w.emit_all(&[
        "",
        "if [ $COMMAND = restore ]; then",
        "    nft_save_file=${VARDIR}/$(basename $0)-nft",
        "    if [ -f $nft_save_file ]; then",
        "        restore_nft_table $nft_save_file || fatal_error \"nft Failed. Input is in ${VARDIR}/.nft-restore-input\"",
        "    else",
        "       fatal_error \"$nft_save_file does not exist\"",
        "    fi",
        "",
    ]);
}

/// The part of `stop_firewall` that restores RESTOREFILE after a failure
/// (`stop_part1` of the iptables script, given): only a configuration saved
/// by a script of this back end is restored (`nft_script` in lib.nftables).
pub fn stop_restorefile(stop_part1: &str) -> String {
    const TEST: &str = "if [ -x $g_restorepath ]; then";
    debug_assert!(stop_part1.contains(TEST));
    stop_part1.replace(TEST, "if [ -x $g_restorepath ] && nft_script $g_restorepath; then")
}

/// The start of `stop_firewall`, up to the part shared with the iptables
/// script: `deletechain shorewallng` deletes the started chain; `stop`,
/// `clear` and `restore` save the rules of the dynamic blacklist chain
/// when the configuration has it (`dynamic`).
pub fn stop_preamble(dynamic: bool, w: &mut Writer) {
    w.emit("    deletechain() { # $1 = shorewallng\n        delete_started_chain\n    }\n\n    case $COMMAND in\n        stop|clear|restore)");
    if dynamic {
        save_dynamic_chain("            ", w);
    }
    w.emit("            ;;\n        *)\n            set +x\n");
}

/// `stop_firewall`: load the stopped ruleset (the chain table of `sb`,
/// iptables tables `tables`). It has the sets of the configuration too, and
/// carries their elements over as a load does, so that the next start
/// finds them.
pub fn stop_load(sb: &RuleBuilder<'_>, tables: &[Table], w: &mut Writer) -> Result<()> {
    w.save_progress_message("Preparing nft input...");
    let carry = save_carried_sets(&sb.ms.sets, STOP_CARRIED, false, w).then_some(STOP_CARRIED);
    w.emit("exec 3>${VARDIR}/.nft-stop-input");
    let mut l = Load::new(&mut *w);
    l.enter_cat();
    generated_by(&mut l, sb.cx.cfg.opts.test, &sb.cx.compiletime);
    load(&mut l, &sb.cx.cfg, Input { chains: &sb.chains, tables, sets: &sb.ms.sets, arp: None, providers: &sb.prov }, carry, true)?;
    let w = l.into_sink();
    w.emit("exec 3>&-");
    run_nft_input("${VARDIR}/.nft-stop-input", carry, "error_message \"ERROR: nft Failed. Input is in ${VARDIR}/.nft-stop-input\"", w);
    w.emit("");
    Ok(())
}

/// Run-time checks of the `&{name}`/`%{name}` address variables and the
/// port variables: nft must take each value (`nft_takes` in lib.nftables).
pub fn verify_address_variables(ctx: &Ctx, rs: &RuleSet, w: &mut Writer) {
    let nil = crate::rtvars::nilip(ctx.family);
    let saddr = format!("{} saddr", family_name(ctx.family));
    for (variable, t) in rs.ms.address_variables.iter() {
        let address = format!("${}", variable);
        if *t == '&' {
            w.emit_all(&[&format!("[ -n \"{a}\" ] || startup_error \"Address variable {v} had not been assigned an address\"", a = address, v = variable), "", &format!("if ! nft_takes \"{}\" {}; then", saddr, address)]);
        } else {
            w.emit_all(&[&format!("if [ -z \"{}\" ]; then", address), &format!("    {}={}", variable, nil), &format!("elif ! nft_takes \"{}\" {}; then", saddr, address)]);
        }
        w.emit_all(&[&format!("    startup_error \"Invalid value ({}) for address variable {}\"", address, variable), "fi\n"]);
    }
    for variable in rs.ms.port_variables.iter() {
        let port = format!("${}", variable);
        w.emit_all(&[
            &format!("if [ -z \"{}\" ]; then", port),
            &format!("    {}=255", variable),
            &format!("elif ! nft_takes \"tcp dport\" {}; then", port),
            &format!("    startup_error \"Invalid value ({}) for port variable {}\"", port, variable),
            "fi\n",
        ]);
    }
}

/// The footer of the script (`prog.footer`, which dispatches the script's
/// commands) with this back end's `reset` command: `reset_command`
/// (lib.nftables) zeroes the counters of the table, or of the chains named
/// as in the table (the CLI's `reset` gives them so).
pub fn prog_footer(footer: &str) -> String {
    const START: &str = "\n    reset)\n";
    const END: &str = "\n    reload)\n";
    let a = footer.find(START).expect("prog.footer has a reset command") + START.len();
    let b = footer[a..].find(END).expect("prog.footer has a reload command after reset") + a;
    format!("{}\tshift\n\treset_command \"$@\"\n\t;;{}", &footer[..a], &footer[b..])
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The reset command of the footer runs reset_command; the rest of the
    /// footer is unchanged.
    #[test]
    fn footer_resets_with_nft() {
        let footer = include_str!("../../../share/runtime/prog.footer");
        let nft = prog_footer(footer);
        assert!(nft.contains("    reset)\n\tshift\n\treset_command \"$@\"\n\t;;\n    reload)\n"), "{}", nft);
        assert!(!nft.contains("$g_tool"));
        let (head, tail) = footer.split_once("    reset)\n").unwrap();
        assert!(nft.starts_with(head) && nft.ends_with(&tail[tail.find("\n    reload)\n").unwrap()..]));
        assert!(super::super::LIB_NFTABLES.contains("reset_command() {"));
    }

    /// lib.nftables names the started chain and the table as the writer
    /// does.
    #[test]
    fn library_names_the_started_chain() {
        assert_eq!(started_chain(), ".kshorewallng");
        let lib = super::super::LIB_NFTABLES;
        assert!(lib.contains(&format!("$g_nftable {}", started_chain())), "{}", lib);
        for f in ["product_is_started()", "shorewallng_is_started()", "shorewallng6_is_started()", "add_started_chain()", "delete_started_chain()", "clear_firewall()", "delete_family_tables()", "nft_takes()", "save_nft_chain()", "save_nft_dynamic()", "save_nft_sets()", "docker_chain_exists()", "reset_nft_counters()", "reset_command()"] {
            assert!(lib.contains(f), "{} missing", f);
        }
    }
}
