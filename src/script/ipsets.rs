// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! The `save_ipsets()`, `zap_ipsets()` and `load_ipsets()` functions of the
//! compiled script (Perl: Chains.pm `ensure_ipsets`, `create_save_ipsets`,
//! `create_load_ipsets`).
//!
//! The sets handled here are the ones the compiler itself relies on: the
//! dynamic blacklisting set, the sets of dynamic zones and the sets named in
//! SAVE_IPSETS. Sets that are only matched in rules are the user's business.

use super::writer::Writer;
use crate::context::Ctx;
use crate::family::Family;

/// Perl: Config.pm::all_ipsets (sorted)
pub fn all_ipsets(ctx: &Ctx) -> Vec<String> {
    let mut s = ctx.zones.ipsets.clone();
    if !ctx.conf.globals.dbl_ipset_name.is_empty() {
        s.insert(ctx.conf.globals.dbl_ipset_name.clone());
    }
    s.into_iter().collect()
}

fn have_ipset_rules(ctx: &Ctx) -> bool {
    ctx.ms.ipset_rules.get() != 0
}

/// True when the script has sets to save and restore.
pub fn have_sets(ctx: &Ctx) -> bool {
    !all_ipsets(ctx).is_empty() || !ctx.conf.globals.saved_ipsets.is_empty() || (!save_setting(ctx).is_empty() && have_ipset_rules(ctx))
}

/// Create the sets that do not exist yet.
// Perl: Chains.pm::ensure_ipsets
fn ensure_ipsets(ctx: &Ctx, w: &mut Writer, sets: &[String]) {
    let counters = if ctx.caps.have("IPSET_MATCH_COUNTERS").unwrap_or(false) { " counters" } else { "" };
    let dbl = &ctx.conf.globals.dbl_ipset_name;
    let mut sets = sets;
    // Perl only recognizes the blacklisting set when it sorts first
    if sets.first() == Some(dbl) {
        sets = &sets[1..];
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
    let set = if sets.len() > 1 {
        w.push_indent();
        w.emit(&format!("for set in {}; do", sets.join(" ")));
        "$set".to_string()
    } else {
        sets[0].clone()
    };
    if ctx.family == Family::Ipv4 {
        if ctx.caps.have("IPSET_V5").unwrap_or(false) {
            w.emit_all(&[
                &format!("    if ! qt $IPSET list {} -n; then", set),
                &format!("        error_message \"WARNING: ipset {} does not exist; creating it as a hash:net set\"", set),
                &format!("        $IPSET create {} hash:net family inet timeout 0{}", set, counters),
                "    fi",
            ]);
        } else {
            w.emit_all(&[
                &format!("    if ! qt $IPSET -L {} -n; then", set),
                &format!("        error_message \"WARNING: ipset {} does not exist; creating it as an iphash set\"", set),
                &format!("        $IPSET -N {} iphash", set),
                "    fi",
            ]);
        }
    } else {
        w.emit_all(&[
            &format!("    if ! qt $IPSET list {} -n; then", set),
            &format!("        error_message \"WARNING: ipset {} does not exist; creating it as a hash:net set\"", set),
            &format!("        $IPSET create {} hash:net family inet6 timeout 0{}", set, counters),
            "    fi",
        ]);
    }
    if sets.len() > 1 {
        w.emit("done");
        w.pop_indent();
    }
}

/// `SAVE_IPSETS` as Perl keeps it: `Yes`, `ipv4` or empty (a list goes to
/// `saved_ipsets`).
fn save_setting(ctx: &Ctx) -> String {
    let v = ctx.conf.str("SAVE_IPSETS");
    if v.eq_ignore_ascii_case("ipv4") {
        "ipv4".to_string()
    } else if ctx.conf.flag("SAVE_IPSETS") {
        "Yes".to_string()
    } else {
        String::new()
    }
}

// Perl: Chains.pm::create_save_ipsets
pub fn create_save_ipsets(ctx: &Ctx, w: &mut Writer) {
    let ipsets = all_ipsets(ctx);
    let saved = &ctx.conf.globals.saved_ipsets;
    let setting = save_setting(ctx);
    w.emit_all(&["#\n#Save the ipsets specified by the SAVE_IPSETS setting and by dynamic zones and blacklisting\n#", "save_ipsets() {"]);
    if !ipsets.is_empty() || !saved.is_empty() || (!setting.is_empty() && have_ipset_rules(ctx)) {
        w.emit_all(&["    local file", "    local set", "", "    file=${1:-${VARDIR}/save.ipsets}"]);
        if !ipsets.is_empty() {
            w.emit("");
            ensure_ipsets(ctx, w, &ipsets);
        }
        if !setting.is_empty() {
            if ctx.family == Family::Ipv6 || setting == "ipv4" {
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
                    &format!("    for set in {}; do", sets.join(" ")),
                    "        if qt $IPSET list $set; then",
                    "            $IPSET save $set >> ${VARDIR}/ipsets.tmp",
                    "        else",
                    "            error_message \"ipset $set not saved (not found)\"",
                    "        fi",
                    "    done",
                ]);
            } else {
                let set = &sets[0];
                w.emit_all(&[
                    "",
                    &format!("    if qt $IPSET list {}; then", set),
                    &format!("        $IPSET save {} >> ${{VARDIR}}/ipsets.tmp", set),
                    "    else",
                    &format!("        error_message 'ipset {} not saved (not found)'", set),
                    "    fi",
                ]);
            }
            w.emit_all(&["", "    grep -q -- \"^create \" ${VARDIR}/ipsets.tmp && mv -f ${VARDIR}/ipsets.tmp $file\n", "", "    return 0", "", "}\n"]);
        }
    } else if !setting.is_empty() {
        w.emit_all(&["    error_message \"WARNING: No ipsets were saved\"", "    return 1", "}\n"]);
    } else {
        w.emit_all(&["    true", "}\n"]);
    }
}

// Perl: Chains.pm::create_load_ipsets
pub fn create_load_ipsets(ctx: &Ctx, w: &mut Writer) {
    let ipsets = all_ipsets(ctx);
    let saved = &ctx.conf.globals.saved_ipsets;
    let setting = save_setting(ctx);
    let havesets = !ipsets.is_empty() || !saved.is_empty() || (!setting.is_empty() && have_ipset_rules(ctx));
    if havesets {
        w.emit_all(&["#\n#Flush and Destroy the sets that we will subsequently attempt to restore\n#", "zap_ipsets() {", "    local set", ""]);
        if ctx.family == Family::Ipv6 || !setting.to_ascii_lowercase().contains("yes") {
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
        let restore = !setting.is_empty() || !saved.is_empty();
        if restore {
            w.emit("    if [ -f ${VARDIR}/ipsets.save ]; then");
            let set = &ctx.conf.globals.dbl_ipset_name;
            if !set.is_empty() {
                w.emit_all(&[
                    "        #",
                    "        # Update the dynamic blacklisting ipset timeout value",
                    "        #",
                    &format!("        awk '/create {}/      {{ sub( /timeout [0-9]+/, \"timeout 0\" ) }}; {{print}};' ${{VARDIR}}/ipsets.save > ${{VARDIR}}/ipsets.temp", set),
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
        crate::compiler::load_configuration(&mut c).unwrap();
        c.zones.ipsets.insert("zzz".into());
        c.zones.ipsets.insert("aaa".into());
        let sets = all_ipsets(&c);
        assert_eq!(sets, vec!["SW_DBL4".to_string(), "aaa".into(), "zzz".into()]);
        assert!(have_sets(&c));
        let mut w = Writer::new();
        ensure_ipsets(&c, &mut w, &sets);
        assert!(w.out.contains("$IPSET -exist create SW_DBL4  hash:net family inet timeout 0"), "{}", w.out);
        assert!(w.out.contains("for set in aaa zzz; do"), "{}", w.out);
    }
}
