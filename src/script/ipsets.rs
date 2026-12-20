// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! The `save_ipsets()`, `zap_ipsets()` and `load_ipsets()` functions of the
//! compiled script (Perl: Chains.pm `ensure_ipsets`, `create_save_ipsets`,
//! `create_load_ipsets`).
//!
//! The sets handled here are the ones the compiler itself relies on: the
//! dynamic blacklisting set, the sets of dynamic zones and the sets named in
//! SAVE_IPSETS. Sets that are only matched in rules are the user's business.

use crate::config::values::SaveIpsets;
use crate::config::capabilities::Cap;
use super::quote::{dq_inner, shell_word, sq_inner};
use super::writer::Writer;
use crate::context::Ctx;
use crate::domatch::MatchState;
use crate::ruleset::RuleSet;
use crate::tc::TcState;
use crate::family::Family;

/// Set names as shell words, separated by spaces.
fn words(sets: &[String]) -> String {
    sets.iter().map(|s| shell_word(s)).collect::<Vec<_>>().join(" ")
}

/// The sets of the dynamic zones and the tc filters, and the dynamic
/// blacklisting set, sorted.
// Perl: Config.pm::all_ipsets
pub fn all_ipsets(ctx: &Ctx, tc: &TcState) -> Vec<String> {
    let mut s = ctx.zones.ipsets.clone();
    s.extend(tc.ipsets.iter().cloned());
    if !ctx.cfg.conf.globals.dbl_ipset_name.is_empty() {
        s.insert(ctx.cfg.conf.globals.dbl_ipset_name.clone());
    }
    s.into_iter().collect()
}

fn have_ipset_rules(ms: &MatchState) -> bool {
    ms.ipset_rules != 0
}

/// True when the script has sets to save and restore.
pub fn have_sets(ctx: &Ctx, tc: &TcState, ms: &MatchState) -> bool {
    !all_ipsets(ctx, tc).is_empty() || !ctx.cfg.conf.globals.saved_ipsets.is_empty() || (save_setting(ctx) != SaveIpsets::No && have_ipset_rules(ms))
}

/// Create the sets that do not exist yet.
// Perl: Chains.pm::ensure_ipsets
fn ensure_ipsets(ctx: &Ctx, w: &mut Writer, sets: &[String]) {
    let counters = if ctx.cfg.caps.have(Cap::IpsetMatchCounters) { " counters" } else { "" };
    let dbl = &ctx.cfg.conf.globals.dbl_ipset_name;
    let mut sets = sets;
    // Perl only recognizes the blacklisting set when it sorts first
    if sets.first() == Some(dbl) {
        sets = &sets[1..];
        let dbl = shell_word(dbl);
        w.emit(&format!("    if ! qt $IPSET list {}; then", dbl));
        w.push_indent();
        if ctx.family == Family::Ipv4 {
            w.emit_all(&["    #", "    # Set the timeout for the dynamic blacklisting ipset", "    #", &format!("    $IPSET -exist create {}  hash:net family inet timeout 0{}", dbl, counters)]);
        } else {
            w.emit_all(&["    #", "    # Set the timeout for the dynamic blacklisting ipset", "    #", &format!("    $IPSET -exist create {} hash:net family inet6 timeout 0{}", dbl, counters)]);
        }
        w.pop_indent();
        w.emit("    fi");
    }
    if sets.is_empty() {
        return;
    }
    // (the set as an argument, the set in a double-quoted message)
    let (set, shown) = if sets.len() > 1 {
        w.push_indent();
        w.emit(&format!("for set in {}; do", words(sets)));
        ("$set".to_string(), "$set".to_string())
    } else {
        (shell_word(&sets[0]), dq_inner(&sets[0]))
    };
    if ctx.family == Family::Ipv4 {
        if ctx.cfg.caps.feature(Cap::IpsetV5) {
            w.emit_all(&[
                &format!("    if ! qt $IPSET list {} -n; then", set),
                &format!("        error_message \"WARNING: ipset {} does not exist; creating it as a hash:net set\"", shown),
                &format!("        $IPSET create {} hash:net family inet timeout 0{}", set, counters),
                "    fi",
            ]);
        } else {
            w.emit_all(&[
                &format!("    if ! qt $IPSET -L {} -n; then", set),
                &format!("        error_message \"WARNING: ipset {} does not exist; creating it as an iphash set\"", shown),
                &format!("        $IPSET -N {} iphash", set),
                "    fi",
            ]);
        }
    } else {
        w.emit_all(&[
            &format!("    if ! qt $IPSET list {} -n; then", set),
            &format!("        error_message \"WARNING: ipset {} does not exist; creating it as a hash:net set\"", shown),
            &format!("        $IPSET create {} hash:net family inet6 timeout 0{}", set, counters),
            "    fi",
        ]);
    }
    if sets.len() > 1 {
        w.emit("done");
        w.pop_indent();
    }
}

/// `SAVE_IPSETS`: Yes, ipv4 or No (a list goes to `saved_ipsets`).
fn save_setting(ctx: &Ctx) -> SaveIpsets {
    ctx.cfg.conf.save_ipsets
}

// Perl: Chains.pm::create_save_ipsets
pub fn create_save_ipsets(ctx: &Ctx, rs: &RuleSet, w: &mut Writer) {
    let ipsets = all_ipsets(ctx, &rs.tc);
    let saved = &ctx.cfg.conf.globals.saved_ipsets;
    let setting = save_setting(ctx);
    w.emit_all(&["#\n#Save the ipsets specified by the SAVE_IPSETS setting and by dynamic zones and blacklisting\n#", "save_ipsets() {"]);
    if !ipsets.is_empty() || !saved.is_empty() || (setting != SaveIpsets::No && have_ipset_rules(&rs.ms)) {
        w.emit_all(&["    local file", "    local set", "", "    file=${1:-${VARDIR}/save.ipsets}"]);
        if !ipsets.is_empty() {
            w.emit("");
            ensure_ipsets(ctx, w, &ipsets);
        }
        if setting != SaveIpsets::No {
            if ctx.family == Family::Ipv6 || setting == SaveIpsets::Ipv4 {
                let select = if ctx.family == Family::Ipv4 { "^create.*family inet " } else { "create.*family inet6 " };
                w.emit_all(&["", "    rm -f $file", "    touch $file", "    local set"]);
                w.emit_all(&["", &format!("    for set in $($IPSET save | grep '{}' | cut -d' ' -f2); do", select), "        $IPSET save $set >> $file", "    done", ""]);
            } else {
                w.emit_all(&["", "    if eval $IPSET -S > ${VARDIR}/ipsets.tmp; then", "        grep -qE -- \"^(-N|create )\" ${VARDIR}/ipsets.tmp && mv -f ${VARDIR}/ipsets.tmp $file", "    fi"]);
            }
            w.emit_all(&["    return 0", "}\n"]);
        } else {
            // ($globals{SAVED_IPSETS} is an array reference, so this branch is always taken)
            let mut sets: Vec<String> = ipsets.iter().chain(saved.iter()).cloned().collect();
            sets.sort();
            sets.dedup();
            w.emit_all(&["", "    rm -f $file", "    touch $file", "    rm -f ${VARDIR}/ipsets.tmp", "    touch ${VARDIR}/ipsets.tmp"]);
            if sets.len() > 1 {
                w.emit_all(&[
                    "",
                    &format!("    for set in {}; do", words(&sets)),
                    "        if qt $IPSET list $set; then",
                    "            $IPSET save $set >> ${VARDIR}/ipsets.tmp",
                    "        else",
                    "            error_message \"ipset $set not saved (not found)\"",
                    "        fi",
                    "    done",
                ]);
            } else {
                let set = shell_word(&sets[0]);
                w.emit_all(&[
                    "",
                    &format!("    if qt $IPSET list {}; then", set),
                    &format!("        $IPSET save {} >> ${{VARDIR}}/ipsets.tmp", set),
                    "    else",
                    &format!("        error_message 'ipset {} not saved (not found)'", sq_inner(&sets[0])),
                    "    fi",
                ]);
            }
            w.emit_all(&["", "    grep -q -- \"^create \" ${VARDIR}/ipsets.tmp && mv -f ${VARDIR}/ipsets.tmp $file\n", "", "    return 0", "", "}\n"]);
        }
    } else if setting != SaveIpsets::No {
        w.emit_all(&["    error_message \"WARNING: No ipsets were saved\"", "    return 1", "}\n"]);
    } else {
        w.emit_all(&["    true", "}\n"]);
    }
}

// Perl: Chains.pm::create_load_ipsets
pub fn create_load_ipsets(ctx: &Ctx, rs: &RuleSet, w: &mut Writer) {
    let ipsets = all_ipsets(ctx, &rs.tc);
    let saved = &ctx.cfg.conf.globals.saved_ipsets;
    let setting = save_setting(ctx);
    let havesets = !ipsets.is_empty() || !saved.is_empty() || (setting != SaveIpsets::No && have_ipset_rules(&rs.ms));
    if havesets {
        w.emit_all(&["#\n#Flush and Destroy the sets that we will subsequently attempt to restore\n#", "zap_ipsets() {", "    local set", ""]);
        if ctx.family == Family::Ipv6 || setting != SaveIpsets::Yes {
            w.emit_all(&[
                "",
                "    if  [ -f ${VARDIR}/ipsets.save ]; then",
                "        while read verb set rest; do",
                "            if [ $verb = create ]; then",
                "                $IPSET flush $set",
                "                $IPSET destroy $set",
                "            fi",
                "        done < ${VARDIR}/ipsets.save",
                "    fi",
            ]);
        } else {
            w.emit_all(&["    if [ -f ${VARDIR}/ipsets.save ]; then", "        $IPSET -F", "        $IPSET -X", "    fi"]);
        }
        w.emit("}\n");
    }
    w.emit_all(&["#\n#Flush and Destroy the sets then load fresh copy from a saved ipset file\n#", "load_ipsets() {"]);
    w.push_indent();
    if havesets {
        w.emit_all(&[
            "",
            "case $IPSET in",
            "    */*)",
            "        [ -x \"$IPSET\" ] || startup_error \"IPSET=$IPSET does not exist or is not executable\"",
            "        ;;",
            "    *)",
            "        IPSET=\"$(mywhich $IPSET)\"",
            "        [ -n \"$IPSET\" ] || startup_error \"The ipset utility cannot be located\"",
            "        ;;",
            "esac",
            "",
            "if [ \"$COMMAND\" = start ]; then",
        ]);
        let restore = setting != SaveIpsets::No || !saved.is_empty();
        if restore {
            w.emit("    if [ -f ${VARDIR}/ipsets.save ]; then");
            let set = &ctx.cfg.conf.globals.dbl_ipset_name;
            if !set.is_empty() {
                w.emit_all(&[
                    "        #",
                    "        # Update the dynamic blacklisting ipset timeout value",
                    "        #",
                    &format!("        awk '/create {}/      {{ sub( /timeout [0-9]+/, \"timeout 0\" ) }}; {{print}};' ${{VARDIR}}/ipsets.save > ${{VARDIR}}/ipsets.temp", sq_inner(set)),
                    "        zap_ipsets",
                    "        $IPSET restore < ${VARDIR}/ipsets.temp",
                    "    fi",
                ]);
            } else {
                w.emit_all(&["        zap_ipsets", "        $IPSET -R < ${VARDIR}/ipsets.save", "    fi"]);
            }
        }
        if !ipsets.is_empty() {
            w.emit("");
            ensure_ipsets(ctx, w, &ipsets);
        }
        w.emit("elif [ \"$COMMAND\" = restore -a -z \"$g_recovering\" ]; then");
        if restore {
            w.emit_all(&[
                "    if [ -f $(my_pathname)-ipsets ]; then",
                "        if chain_exists shorewall; then",
                "            startup_error \"Cannot restore $(my_pathname)-ipsets with Shorewall running\"",
                "        else",
                "            zap_ipsets",
                "            $IPSET -R < $(my_pathname)-ipsets",
                "        fi",
                "    fi",
            ]);
        }
        if !ipsets.is_empty() {
            w.emit("");
            ensure_ipsets(ctx, w, &ipsets);
            w.emit("elif [ \"$COMMAND\" = reload ]; then");
            ensure_ipsets(ctx, w, &ipsets);
        }
        w.emit("fi");
    } else {
        w.emit("true");
    }
    w.pop_indent();
    w.emit("}\n");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compiler::tests_support::case_ctx;

    #[test]
    fn blacklist_set_is_added_and_sorted() {
        let mut c = case_ctx("v4-ifopts");
        crate::compiler::tests_support::load(&mut c).unwrap();
        // a dynamic zone's set and the tc filters' sets, merged and sorted
        let mut zm = crate::zones::ZoneModel::default();
        zm.ipsets.insert("mmm".into());
        c.set_zone_model(zm);
        let mut tc = TcState::default();
        tc.ipsets.insert("zzz".into());
        tc.ipsets.insert("aaa".into());
        let sets = all_ipsets(&c, &tc);
        assert_eq!(sets, vec!["SW_DBL4".to_string(), "aaa".into(), "mmm".into(), "zzz".into()]);
        assert!(have_sets(&c, &tc, &MatchState::default()));
        let mut w = Writer::new();
        ensure_ipsets(&c, &mut w, &sets);
        assert!(w.out.contains("$IPSET -exist create SW_DBL4  hash:net family inet timeout 0"), "{}", w.out);
        assert!(w.out.contains("for set in aaa mmm zzz; do"), "{}", w.out);
    }
}
