# shorewallng — Developer Guide

This guide helps a developer find their way around the shorewallng code base:
what the program does, how the code is laid out, how data moves through it,
and where to look when you need to change something. For user documentation,
see `README.md`, `docs/MIGRATION.md` (moving an existing configuration
to shorewallng), `docs/DIFFERENCES.md` (the deliberate differences from
the program shorewallng is derived from) and the man pages in
`docs/man/`. The tests are described in `docs/TESTING.md`.

---

## 1. What the program is

shorewallng is one Rust binary (`shorewallng`, with `shorewallng6` as a
symbolic link) that has two jobs:

1. **A compiler.** It reads a directory of configuration files
   (`zones`, `interfaces`, `policy`, `rules`, `snat`, `providers`, ... and
   `shorewallng.conf`) and writes a **POSIX shell script**. The script holds:
   - the ruleset as `iptables-restore` / `ip6tables-restore` input, and
   - shell functions (a runtime library plus generated code) that set up
     routing, traffic shaping, proxy ARP, `/proc` settings, ipsets and so on,
     and that handle `start`, `stop`, `reload`, `enable`, and the other
     commands.
2. **A command-line front end (CLI).** Commands such as `start`, `restart`,
   `stop`, `status`, `show ...`, `dump`, `drop`, `open` and `safe-restart`.
   The lifecycle commands compile in-process, then run the generated script.
   The reporting and dynamic commands call system tools (`iptables`, `ip`,
   `tc`, `ipset`, `conntrack`, ...) directly.

The output is for nftables (`src/backend/`), whose script loads the rules
with `nft` into shorewallng's own table, unless `BACKEND=iptables` selects
the iptables back end. The address family (IPv4
or IPv6) is a per-run setting: it comes from `-4`/`-6`/`--family`, or from the
program name (any name that ends in `6`).

The Rust code, its tests and the recorded snapshots are the source of
truth: the snapshots record what the compiler and the CLI write, and the
review of their diff is the review of a change of behaviour.

---

## 2. Repository layout

| Path | What it holds |
|------|---------------|
| `src/main.rs` | Entry point; installs the panic hook (`cli::panic_hook`) and hands `argv` to `cli::main`. |
| `src/lib.rs` | Module list; `VERSION`; the `static_re!` macro. Everything is a library so integration tests can drive it. |
| `src/cli/` | The command-line front end (option parser, dispatcher, lifecycle, reporting, dynamic commands, lock, errors to the system log, panic hook). |
| `src/options.rs` | `Options`, the compiler's settings (built by `cli/args.rs`). |
| `src/compiler.rs` | The compiler pipeline driver and `write_script`. |
| `src/backend/` | The back ends (`BACKEND=`): `preview` and `script` hand the rule set to the configured back end's writer. `mod.rs` also names the settings that only the iptables back end uses (`IPTABLES_PROGRAMS`: IPTABLES, IP6TABLES, ARPTABLES, IPSET): with `BACKEND=nftables`, `used_setting` gives them as empty to the capability probe and the CLI, and `ignored_options` the warning for each one that is set. `iptables.rs` is the iptables writer (it calls `chains/emit.rs` and the script stage); `nftables/` is the nftables writer: `mod.rs` writes the table, its base chains and the rules as `nft` commands through the here-document state machine of `chains/heredoc.rs`, and holds `LIB_NFTABLES` (`share/runtime/lib.nftables`, the run-time library for its scripts); `names.rs` maps chain names to names nftables takes and back; `strings.rs` writes comments and log prefixes as nft strings (characters, length limits); `script.rs` writes the parts of the firewall script that differ from the iptables script (finding nft, `setup_netfilter`, the stopped ruleset, the chain that says the firewall is started; every load, the stopped ruleset and `clear` delete the other tables of the address family in the same transaction, listed at run time by `delete_family_tables` in `lib.nftables`; the rules of the dynamic blacklist chain are saved to `${VARDIR}/.nft-dynamic` and put back by every load; `restore` loads the table that the CLI's `save` listed (`restore_nft_table`); `save_ipsets` writes the carried sets' elements as nft commands, which `start` takes from `ipsets.save` with SAVE_IPSETS; every load goes through `nft_load`, which names the configuration line of each rule nft refused, from the `#@ <file>:<line>` comment that `mod.rs` `load` writes before the rules of each configuration line, from `Rule::origin`), which the script stage (`script/gen.rs`) calls when `BACKEND=nftables`, with the run-time functions of `lib.nftables` taking the place of those that run iptables; `rules.rs` writes one rule from its matches (`matches.rs`) and its target (`targets.rs`), with a `counter` before the target in every rule, or names the match or target it does not support yet (`Missing::NotYet`: a few rarely used options that nftables could express) or does not support at all (`Missing::Unsupported`: the features that have no nftables form, an error that says to set `BACKEND=iptables`), which stops the compile; before that, `rawtext.rs` reads the raw iptables text of the rule (the `Match::Module` and `Target::Text` values that the compiler could not type, and header values with words after them) as iptables would (getopt-style option abbreviations, the options' other names, protocol modules), retypes it with `chains/modargs.rs` and `chains/targetargs.rs`, or stops the compile with an error that names the text and the rule's configuration line (`Missing::Untranslated`); it also holds the nftables text of `;;nft` and `NFT(...)`, which the readers (`config/columns.rs`, `rules::nft_action`) store as the match `-m ;;nft <word>` and the target `;;nft <word>` (`NFT_TEXT`; the word is the text with white space, `%`, non-ASCII characters and a leading `-` or `!` percent-encoded, a form no configuration text can take, as `;;` cannot appear in a column) and the writer writes as it is; `merge.rs` merges, with OPTIMIZE category 16, adjacent rules of a chain that are the same but for one value of one match (an interface name, an address or network, an ICMP type, a TCP flag value, an address type, a port) into one rule that tests the values as an anonymous set: `mod.rs` `load` gives it each run of rules at one shell level with no command between them (`merge_lines`), except in the dynamic blacklist chain and, unless OPTIMIZE_ACCOUNTING, accounting chains (`merges_rules_of`); it compares the typed matches and the texts written for them, which `rules.rs` keeps in `Body::shape`, merges only values that cannot match the same packet, never inverted values, run-time values, matches with state (rate limits, recent lists, nfacct, nftables text) or rules without a target, and joins the comments and origins as the optimizer's port combining joins comments; `sets.rs` declares the dynamic sets that the hashlimit, connlimit and recent matches keep their state in (a recent list that rules test with different `--seconds` is a set for each, planned by `mod.rs` `load` before any rule is written), the conntrack helper objects of the CT targets, the named counters of the nfacct match (`nfacct.<object>`), and the chains that the writer adds of its own: `mark/save-<mask>` and `mark/restore-<mask>`, which copy the bits of a mask between packet and connection mark with one rule per value that the configuration can give those bits (CONNMARK with a mask, unless the kernel has NFT_REG_BITWISE; the values are found by `marks.rs` before any rule is written, from every mark change of the rules and the marks of `load=` providers, and a value known only at run time is an error), and `tproxy/<n>`, which gives a packet to a TPROXY socket or drops it; it also writes the declarations and elements of the sets of the `sets` file and of the sets the compiler declares itself (`declaration`, `elements`), which `mod.rs` `load` puts at the start of the table, followed by an `include` of the elements that `script.rs` saved before the load (`save_nft_sets` in `lib.nftables`; a load that fails with them is run again without them); `matches.rs` matches a set (`set_key`: the key of the set's fields and directions) and `targets.rs` writes the SET target (ADD/DEL) as `add`, `update` or `delete @set`. `lib.nftables` has `distribute_load` for the providers with the `load` option, and `reset_command`, the script's `reset` for this back end (`script.rs` `prog_footer` puts it in the copy of `prog.footer`). `arp.rs` writes the entries of the arprules file (typed by `rules/arp.rs` as `ArpRule`, beside the arptables text) as the INPUT and OUTPUT base chains of a second table, `table arp shorewallng`, which `mod.rs` `load` writes after the `ip` table in the same transaction (an entry with both SOURCE and DEST is an error: the arp family has no forward hook); the CLI's `save`, `show arptables` and `dump` list that table with nft. `json.rs` reads JSON (section 11, "The JSON reader"), and `listing.rs` reads nft's JSON listings (`nft -j list ...`) with it into tables, chains, rules (handle, comment, counter, statements), sets with their elements and named counters, for the CLI. The CT targets that give a helper or connection events are also written in a copy of the raw table's chains that runs just after connection tracking (`ct/` chain names, `mod.rs` `load`); NETMAP becomes `dnat prefix to` or `snat prefix to` by the base chains that reach its nat chain. Docker's chains, and the commands that save or put back Docker's rules, are left out; the UPnP chains' rules are saved by `reload` as nft commands (`save_nft_chain` in `lib.nftables`) and put back by the same commands as with iptables. |
| `src/context.rs` | `Ctx`, the reading context every stage reads through (the Config and ZoneModel stages, the file reader, the position, diagnostics, `System`). |
| `src/ruleset.rs` | The RuleSet stage's `RuleBuilder` (the chain table and the rest of the state the rule files build) and its result, the read-only `RuleSet`. |
| `src/config/` | Reading the configuration: file reader/preprocessor, `shorewallng.conf` (the option table `optdesc.rs`, validation in `conf.rs`, the value parsers in `values.rs`), params, capabilities (the table `capdesc.rs`; a file or the kernel probes of both back ends), installation paths, column splitting, variable expansion, the environment and its record (`environment.rs`), `?IF` expressions. |
| `src/zones.rs` | Zones, interfaces and hosts (the zone model). |
| `src/chains/` | The chain table (arena of chains and typed rules), rule expansion, logging rules, the optimizer, and the emitter for `iptables-restore` text. |
| `src/rules/` | Everything that turns configuration files into rules: actions and macros, policies, the rules file, NAT/SNAT, mangle, conntrack, accounting, ARP, maclist, tunnels, the zone matrix, and the `sets` file (`sets.rs`, read with `BACKEND=nftables` only: the declared sets with the dynamic blacklist and dynamic zone sets, `MatchState::sets`, and the checks of the `+name` references and ADD/DEL rules against them). |
| `src/proto.rs` | The PROTO / DEST PORT(S) / SOURCE PORT(S) columns: one parser (`parse_proto_ports` -> `ProtoSpec`) and the port validators, giving the matches of the rules files (`do_proto`) and of `stoppedrules` (`do_iproto`), which differ only for ipp2p. The port and ICMP types: `Port`, `PortRange`, `PortSpec`, `PortList`, `IcmpType`. |
| `src/domatch.rs`, `src/matches.rs` | Match builders. `domatch.rs`: the builders for the rule columns (rate limits, user, time, ipsets, marks, interfaces, networks, ...), which return typed matches. `matches.rs`: interface, network and state matches for the rules the compiler builds itself (common rules, zone matrix, policies, providers, `stoppedrules`, ...), made through the same builders. |
| `src/ipaddrs.rs` | Address, network, range, protocol and service parsing and validation. Addresses are parsed with `std::net` (`parse_ipv4`, `parse_ipv6`); the validators return typed values that keep the text as written (`Address`, `Network` over `Net`/`Ipv4Net`/`Ipv6Net`, `Range` over `IpRange`, `Host`). The address corpus `tests/fixtures/addresses/corpus.txt` records every input whose result the stricter `std::net` parsing changed (newly rejected, newly accepted, and IPv6 ranges ordered by value). |
| `src/providers/` | Multi-ISP: providers, rtrules, routes, optional interfaces, route marking. `parse.rs` reads the files into the typed `ProvState` (the providers, their rtrules and routes as `RtRule` and `Route` values, and `Provider::script`: what each provider's functions need from the reading stage) and builds the route-marking rules; `emit.rs` writes the provider functions, the provider part of `setup_routing_and_traffic_shaping()` and the optional-interface code from that data in the script stage. |
| `src/tc/` | Traffic shaping: tcdevices, tcclasses, tcfilters, tcinterfaces, tcpri. `parse.rs` reads the files into the typed `TcState` (devices, classes, filters, and `TcState::script`: the functions and setup the script needs); `emit.rs` writes the `setup_<dev>_tc` functions and the traffic-shaping part of `setup_routing_and_traffic_shaping()` from that data in the script stage. |
| `src/rtvars.rs` | Run-time variables (interface addresses and networks that are only known when the script runs). |
| `src/script/` | Generation of the firewall script (`gen.rs`), the indenting text writer (`writer.rs`), the ipset save/load functions (`ipsets.rs`), and shell quoting (`quote.rs`). |
| `src/system.rs` | The `System` trait (processes, files, DNS, time, uid, the environment, standard error) with `RealSystem` and the test double `FakeSystem`; `XtablesWait`, the xtables-lock policy. |
| `src/diag.rs` | `Error`, `ErrorKind`, `Location`, and `Diag` (warnings and progress messages). |
| `src/family.rs` | The `Family` enum (IPv4/IPv6) and per-family constants. |
| `share/` | Data installed to `/usr/share/shorewallng`: `actions.std`, `Actions/`, `Macros/`, `ipv6/Macros/` (IPv6-only overrides), `configfiles/` (the empty templates installed in `/etc`), `Samples/` (under the LGPL 2.1 or later; `Samples/LICENSE` is its text), `helpers`, `wait4ifup`. `runtime/` (the shell libraries) is built into the binary and not installed. |
| `docs/man/` | DocBook XML man pages (`make man` renders them to `target/man`). |
| `docs/*.md` | `MIGRATION.md` and `DIFFERENCES.md` (user documentation that the README points to and the Debian package installs), `TESTING.md` (the test tiers) and this guide. |
| `pkg/` | systemd units, the SysV init script, `/etc/default` file, Debian packaging (`pkg/deb`, copied to `debian/` by `make deb`), and OpenWrt packaging. |
| `tests/` | Integration tests, the test cases (`tests/cases/`, `tests/golden/extra/`), the golden snapshot (`tests/golden/`), and helper scripts (section 9). |
| `Makefile` | Build, test, lint, man pages, install, deb and OpenWrt targets. |
| `README.md`, `CHANGELOG.md` | The user overview (with the versioning policy) and the changes of each version. |
| `COPYING`, `AUTHORS` | The licence (GPL-2.0-or-later, with the exceptions that `AUTHORS` and `pkg/deb/copyright` list) and the authors and credits. |

---

## 3. Building and testing

The Makefile uses Ubuntu 24.04's versioned toolchain (`cargo-1.91`). Use
`make CARGO=cargo` to use another toolchain. The minimum Rust version is 1.85.

```sh
make build        # cargo build
make test         # unit, golden and CLI tests (no root needed)
make golden       # only the golden test (tests/golden.rs)
make golden-update  # rewrite both golden snapshots after an intended change
make clippy       # must exit 0
make man          # render man pages (xsltproc, docbook-xsl)
make release      # optimized build (opt-level=z, LTO, panic=abort, stripped)
make openwrt      # the OpenWrt packages, with the SDK in ../openwrt
make test-kernel  # opt-in: real firewalls and the CLI's command sequences in `unshare -rnm`
make test-packets # opt-in: probes through a started firewall between namespaces
make test-nft     # opt-in: nft --check and loads of the nftables output in `unshare -rn`
```

`docs/TESTING.md` describes each test tier and what it needs.

A quick check of a configuration without root and without probing the kernel:

```sh
target/debug/shorewallng check -r --test \
    --share-dir=$PWD/share \
    --capabilities=tests/fixtures/capabilities/ipv4.capabilities \
    share/Samples/ipv4/two-interfaces
```

* `-r` (`--preview`) prints the ruleset instead of only checking it.
* `--test` makes the output deterministic (no timestamps or versions).
* `--capabilities` skips the kernel probe, which needs root.
* `--share-dir` points at the repository's `share/` tree instead of the
  installed one.

The samples and the test cases (`tests/cases/<case>/config`,
`tests/golden/extra/<name>/config`) compile as they are; the cases set
BACKEND=iptables (section 9).

To compile a script, use `compile` with the same options plus an output file
(`-` writes to standard output).

---

## 4. Architecture at a glance

```
                         +------------------------------+
 argv ──> cli::main ──>  | args::parse (cli/args.rs)    |
                         +--------------+---------------+
                                        |
         +---------------+--------------+-------------+-------------------+
         |               |                            |                   |
   compile / check    lifecycle                 show / dump / ...      drop / open /
   (Options)       (cli/lifecycle.rs)           (cli/show.rs,         blacklist ...
         |          start, restart, ...          report.rs, log.rs)  (cli/dynamic.rs)
         |               |                            |                   |
         |      compile in-process to                 |                   |
         |      $VARDIR/.start|.restart|.reload       |                   |
         v               v                            v                   v
   +---------------------------+              system tools via `System`
   | compiler::build_ruleset   |              (iptables, ip, tc, ipset, conntrack...)
   |  Config -> ZoneModel ->   |
   |  RuleSet (sec. 5)         |
   +-------------+-------------+
                 |
        +--------+---------+
        |                  |
  compiler::preview   script::generate_script ──> compiler::write_script
 (chains/emit.rs)          (script/gen.rs)        (O_EXCL temp file + rename, 0700)
                                   |
                                   v
                   $VARDIR/firewall (POSIX sh script)
                   runs `iptables-restore` and the runtime
                   functions; started by cli::script::Runner
```

There are two layers of state:

* **Compile time** — four stages, each with its inputs and its result in
  its signature (section 5.2): Config, ZoneModel, RuleSet and Script. They
  read files through one reading context, `Ctx` (`src/context.rs`). The
  rule files are processed by `RuleBuilder` (`src/ruleset.rs`), which owns
  the chain table and the rest of the ruleset state; each part of that
  stage is an `impl RuleBuilder<'_>` block in its own module. The stage
  returns a read-only `RuleSet`, which the previews and the script stage
  read. There is no interior mutability in the compiler.
* **Run time** — the generated script is self-contained. It includes the
  runtime libraries `share/runtime/lib.runtime` and `lib.common` (built into
  the binary with `include_str!`; they are not installed, and the script
  names them without a path), the user exit files (`init`, `start`, `started`, `stop`, ...)
  wrapped in `run_*_exit()` functions, and `prog.footer` (the script's own
  command dispatcher).

The state directory `VARDIR` (`/var/lib/shorewallng` by default) holds the
compiled `firewall` script, the lock file, saved restore files,
`.iptables-restore-input` and some state files that the reporting commands
read.

---

## 5. Data flow: from configuration directory to script

### 5.1 Entry and options

1. `main.rs` installs the panic hook (`cli::panic_hook::install`), then
   calls `cli::main` (`src/cli/mod.rs`).
2. `args::parse` (`src/cli/args.rs`) reads the whole command line with
   lexopt, driven by one table, `args::OPTIONS`: each row is an option
   (short letter, long name, whether it takes a value) and its `Scope`:
   `Global` (before the command; a usage error with `compile`/`check`),
   `GlobalAll` (before the command, and also for `compile`/`check`),
   `Shared` (a global option that is also a `compile`/`check` option),
   `Compiler` (`compile`/`check` only) or `Command(&[...])` (the commands
   that accept it, after the command word). It returns an `Invocation`. For `compile`/`check` that
   is a finished `Options` (the global options and the compiler options, in
   any order around the command word); otherwise the `Globals` (`-4/-6`,
   `-q/-v`, `--verbosity`, `-c dir`, `-N`, `-T`, ...), the command word and
   its raw arguments.
3. For `compile`/`check`, `compiler_command` builds a `Ctx` from the
   `Options` and calls `compiler::compile`.
4. Every other command goes through `run_command`. The `COMMANDS` table maps
   each command name to a `Kind` (`Lifecycle`, `Report`, `Dynamic`, ...).
   A command with options of its own reads them with
   `args::command_options(command, args)`, which uses the same table and
   returns the option letters seen, their values and the remaining
   arguments.

### 5.2 The compiler pipeline

`compiler::build_ruleset` (`src/compiler.rs`) is the backbone. It runs
three stages, each returning its result:

* the Config stage, `load_configuration(opts, sys, diag) -> Config`,
  installed in the reading context as the read-only `Ctx::cfg`;
* the ZoneModel stage, `determine_zone_model(ctx) -> ZoneModel`, installed
  as the read-only `Ctx::zones`;
* the RuleSet stage, `rule_set(ctx) -> RuleSet`: a `RuleBuilder` over the
  reading context runs steps 4 to 19 and `RuleBuilder::finish` hands over
  the chain table, the tables in use, the rules state (arptables, the
  addresses to add, ...), the run-time variables, the match builders'
  state (address and port variables, nfacct objects, ipsets) and the
  provider and traffic-shaping data.

The order of the steps matters: later steps read state that earlier steps
left in the builder.

| # | Call | Where | What it does |
|---|------|-------|--------------|
| 1 | `load_configuration` | `compiler.rs`, `config/mod.rs::get_configuration` | The Config stage: returns a `Config` (family, options, paths, the typed `Conf`, capabilities, CONFIG_PATH, the variables and params), installed as the read-only `Ctx::cfg`. Resolves installation paths (`config/install_paths.rs`). Reads `shorewallng.conf` through the preprocessor (`read_conf_file`). Reads `params` (`config/params.rs`: a native parser for simple assignments, with a `/bin/sh` fallback). Loads capabilities from a file (`config/capabilities.rs`; as root, a capability the file does not list gets a `LazyProbe` and is probed when first needed), or probes the kernel (`config/probe.rs`; see 6.10). Validates options into the typed `Conf` and computes `Conf::globals` (`config/conf.rs::validate`). |
| 2 | `check_legacy_files(&Config)` | `config/migration.rs` | Rejects dropped legacy files (`masq`, `tcrules`, ...). |
| 3 | `determine_zone_model` | `compiler.rs`, `zones.rs` | The ZoneModel stage: reads `zones`, `interfaces` and `hosts` and makes the zone report; returns a `ZoneModel`, installed as the read-only `Ctx::zones` by `Ctx::set_zone_model`. |
| 4 | `init_chains` | `compiler.rs`, `chains/mod.rs::initialize_chain_table` | The RuleSet stage starts (`RuleBuilder::new`). Creates the chain table, the built-in chains and the standard chains (plus the Docker chains if `DOCKER=Yes`). Then `read_sets` (`rules/sets.rs`) reads the `sets` file with `BACKEND=nftables`. |
| 5 | `process_actions` | `rules/actions.rs` | Reads `actions.std` and `actions` and fills the action table. |
| 6 | `process_policies` | `rules/policy.rs` | Reads `policy` and creates the zone-to-zone policy chains. |
| 7 | `add_common_rules` | `rules/common.rs` | Adds the standard rules, one step per chain or feature, in this order (which is the order of the rules in each chain): `setup_reject_chain`, Docker, `setup_dbl_chains` (dynamic blacklisting), MSS clamping, FASTACCEPT, `setup_sfilter_chains`, then for each interface `add_interface_common_rules` (sfilter, blacklisting with its `nodbl` hosts, FASTACCEPT), `setup_rpfilter`, `setup_smurfs`, `setup_dhcp`, `setup_tcpflags`, `setup_upnp` and the SYN-flood chains. |
| 8 | `process_tc` | `tc/parse.rs` | Reads the traffic-shaping files into `RuleBuilder::tc` (`TcState`): devices, classes, typed filters, and the `setup_<dev>_tc` functions to write (`TcScript::functions`). Writes no script text. |
| 9 | `process_providers` | `providers/parse.rs` | Reads `providers`, `rtrules` and `routes` into `RuleBuilder::prov` (`ProvState`), and records, provider by provider, the run-time variables and variable names their functions use (`Provider::script`). Writes no script text. |
| 10 | `process_arprules` | `rules/arp.rs` | IPv4 only; builds arptables input. |
| 11 | `setup_snat`, `setup_nat`, `setup_netmap` | `rules/snat.rs`, `rules/natfile.rs` | The `snat`, `nat` and `netmap` files. |
| 12 | `setup_mac_lists(1)` | `rules/maclist.rs` | MAC verification, first pass: the per-interface MAC chains and the `maclist` file. |
| 13 | `process_rules` | `rules/process.rs` → `rules/rule.rs` | `blrules`, then `rules` with its `?SECTION`s. Each line becomes `process_rule`, which expands macros and actions and calls `expand_rule`. The current section is a `rules::Section` (`Blacklist` for blrules, `PolicyAction` for the policy actions; `None` before the first). |
| 14 | `setup_conntrack`, `setup_tunnels`, `setup_mac_lists(2)` | `rules/raw.rs`, `rules/tunnels.rs`, `rules/maclist.rs` | The `conntrack` file (CT/helper/NOTRACK rules), `tunnels`, and the second MAC verification pass (the jumps to the MAC chains). |
| 15 | `complete_policy_chains` | `rules/policy.rs` | Adds the policy (default action, logging, policy actions) to the end of each chain. |
| 16 | `setup_accounting` | `rules/accounting.rs` | The `accounting` file, if `ACCOUNTING=Yes`. |
| 17 | `setup_providers`, `setup_tc`, `setup_ecn` | `providers/parse.rs`, `rules/common.rs` (`tc/parse.rs::setup_tc_script`), `rules/mangle.rs` | Route marking and the provider warnings (the load sum, with no location; NULL_ROUTE_RFC1918, at the routes entry), the mangle skeleton, `tcpri`, ECN. `setup_tc_script` records what the script's `setup_routing_and_traffic_shaping()` does about traffic shaping (`TcScript::setup`: copy `tcstart` or call the device functions). |
| 18 | `generate_matrix` | `rules/matrix.rs` | Builds the jumps from `INPUT`/`OUTPUT`/`FORWARD` (and the nat/raw chains) to the zone-pair chains, per interface and host group. |
| 19 | `optimize` | `chains/mod.rs::optimize_level0`, `chains/optimize.rs`, `rules/policy.rs::optimize_policy_chains` | Removes unreferenced chains, then applies the `OPTIMIZE` categories (`config::values::Optimize`). Then `RuleBuilder::finish` returns the `RuleSet`. |

Then one of two things happens with the `RuleSet`, through the writer of
the back end that `BACKEND` selects (`src/backend/`; the description below
is the iptables writer's; the nftables writer writes the same table loop as
`nft` commands and stops with an error at the first rule it does not support
yet):

* **Preview** (`check -r`): `compiler::preview(&Config, &RuleSet,
  compiletime)` renders the tables as text
  (`chains/emit.rs::preview_netfilter_load`) and adds the arptables part.
* **Script** (`compile`): the Script stage, `script::gen::generate(ctx,
  &RuleSet)` (through `backend::script`), writes the script. It reads the rule set and never changes
  it; it reads its own files (the user exits, `proxyarp`, `helpers`,
  `stoppedrules`) and gives interface variable names through the reading
  context. The stopped firewall's ruleset is built by a second
  `RuleBuilder` (`RuleBuilder::resume`), which continues from a copy of
  the rule set's state with a new chain table. The script is written in this order:
  1. the header, `lib.runtime`, `lib.common`, `lib.private` and the user exit
     functions
  2. the common setup (proxy ARP, `/proc` settings, log back end, ...)
  3. the tc device functions (`tc::emit::functions`) and the provider
     functions (`providers::emit::functions`), then
     `setup_routing_and_traffic_shaping()` (`providers::emit::routing`, then
     `tc::emit::setup`)
  4. `initialize()` (global variables, exported params)
  5. `setup_netfilter()`, which writes the `iptables-restore` input to fd 3
     with `cat >&3 << __EOF__` here-documents and then runs the tool
  6. `stop_firewall()`, which builds the stopped ruleset from `stoppedrules`
  7. the up/down handling for optional interfaces
  8. `info_command()` (the compile time and version; not with `--test`)
  9. `prog.footer`

  The environment record (section 6.3) is inserted as the fourth line
  once the whole script is written.

  `compiler::write_script` then fills in the SHA-1 placeholders and writes
  the script safely: it creates a new temporary file in the target
  directory (`create_temp`: `O_EXCL`, mode `0700`, the hidden name
  `.<basename>.<pid>.<nanos>.<n>`, retried while the name exists, so an
  existing file or symbolic link there is never followed), sets mode
  `0700` on it whatever the umask, writes and `fsync`s it, renames it over
  the target and `fsync`s the directory; on an error the temporary file is
  removed. An existing target is replaced only if `is_compiled_script`
  says so: an executable regular file that starts with `#!` and has
  `compiler::SCRIPT_HEADER` ("Compiled firewall script generated by
  shorewallng", the name also as "Shorewallng") in its first five lines. Anything else is a `File` error (status 1).

`compiler::compile` with no output file runs the stages up to the rule set
and reports the configuration verified; the CLI never asks for that, because
its `compile` with no output file writes `$VARDIR/firewall`
(`cli::compiler_command`). `check` generates
the whole script in memory (which also compiles `stoppedrules`) and discards
it. Both go through `compiler::compile_to_checked_script`, which runs
`compiler::check_script_syntax`: `$SHOREWALLNG_SHELL -n /dev/stdin` (`/bin/sh`
when SHOREWALLNG_SHELL is not executable) on the text, before anything is
written. A syntax error is an `ErrorKind::Syntax` error with the script
line; `Script::origins` (below) turn it into the user exit's file and line.
An error that the shell reports away from the copied lines (an unterminated
quote is found at the end of the script) is traced by running `-n` on each
copied file's lines alone. `compile_to_script` (used by the tests) does not
run the shell.

### 5.3 How one rule becomes iptables rules

```
rules line ──Reader──> Line{text}            (comments, continuation, ?IF, $VARS expanded)
          ──split_line──> Vec<String> columns  (config/columns.rs; "-" means not given)
          ──process_raw_rule / process_rule──> rules/rule.rs
               * the ACTION column is decoded: standard target, macro, action, inline, NAT
               * macros are expanded recursively (rules/actions.rs, nesting limit 10)
               * actions get their own chain, named after the normalized action,
                 created once and reused (`use_action`)
               * PROTO/PORTS/... columns -> typed matches (proto.rs do_proto, domatch.rs do_ratelimit...),
                 kept in a MatchSeq with the iptables text after `;;`
          ──MatchSeq::merge──> Vec<Match>       (add_match merges repeated options; only the `;;` text is parsed)
          ──expand_rule──> chains/expand.rs
               * SOURCE/DEST lists, interfaces, networks, exclusions (`!`),
                 ORIGINAL DEST, logging, and the jump to the target
          ──add_ijump / insert_ijump──> Chain.rules (typed Rule { matches, jump, target, ... })
          ──emit::format_rule──> "-A chain -p 6 --dport 22 -j ACCEPT -m comment --comment ..."
```

`process_rule` builds one rule in steps that share a `RuleWork` (the
columns, the decoded ACTION and what each step adds): `decode_rule_action` (split the ACTION, take
the inline matches, look the target up), `expand_rule_macro`,
`check_rule_action` and `rule_target` (parameters, sections, the targets
with an irregular syntax), `rule_zones` and `rule_chain` (the zones and the
chain; a wildcard rule can be skipped here), `expand_rule_action` or
`expand_rule_inline`, `build_rule_matches`, `rule_helper` and `rule_nat`
(the raw-table and nat-table parts), and `emit_filter_rule`. In the same
way `expand_rule` expands each SOURCE/DEST pair with `expand_source_dest`, whose
steps share an `Expansion`: `expansion` (target and log level),
`expansion_interfaces`, `expansion_networks` (trivial exclusions become
negated matches), `mark_exclusions` (RETURN and CONTINUE rules), then
`exclusion_chain` for a non-trivial exclusion or `expand_networks`.
The snat and mangle files work the same way. `process_snat_for_proto` decodes the
ACTION into a `SnatRule` (`decode_snat_action`), reads DEST (`snat_dest`),
then for each interface finds the chain (`snat_chain`), adds the IPSEC
matches and the new source (`snat_to`, `snat_address`) and emits the rule
(`snat_inline` or `emit_snat_rule`, with `snat_action_target` and
`add_snat_aliases`). `process_mangle_rule_for_proto` takes the designator
(`mangle_designator`), the command (`decode_mangle_command`), `$FW` in
SOURCE and DEST (`mangle_fw_columns`) and the parameters
(`check_mangle_columns`), runs the command (`mangle_action`, an inline
action, or `mangle_command`, which hands the larger builtin commands to
one function each: `mangle_set`, `mangle_classify`, `mangle_tcpmss`, ...),
then picks the chain (`mangle_rule_chain`) and emits the rule
(`emit_mangle_rule`).

Match builders return typed matches (`chains::Match`). Repeated options of
a rule are merged in the order in which they are given, and the text that
the configuration adds after `;;` is read as rule text and merged with
them, so the order of the options and of that text matter. A rule's matches are therefore kept,
in order, in a `chains::MatchSeq` of typed matches and configuration text,
and merged once by `MatchSeq::merge` (through `RuleBuilder::merge_matches`):
the typed matches go to `add_match` as they are, and only the text is parsed
(`chains::transform`). Text that starts with parameters continues the option
before it (`;; --syn` after the PROTO column gives `-p 6 --syn`), and text
that ends in `!`, `-m`, `-j` or `-g` is read together with the matches after it,
as one rule text. `add_match` applies the merge rules
per kind of match (headers once, conntrack options joined with `,`,
repeated modules kept or merged depending on KLUDGEFREE). Do not bypass
`merge_matches` or `add_match` when you add a match to a rule, or these
rules will no longer apply. `emit` (`format_match`, `format_rule`) is the
only place that writes matches as text.

---

## 6. Key abstractions

### 6.1 `Ctx`, `RuleBuilder` and `RuleSet` (`src/context.rs`, `src/ruleset.rs`)

`Ctx` is the reading context that every stage reads through:

* `family`, `diag`, and `sys` (an `Rc<dyn System>`: `Ctx::new` takes a
  `Box<dyn System>`, and the capabilities keep a second handle for their
  lazy probe, §6.10)
* `cfg` (`Rc<Config>`, `config/mod.rs`): the Config stage. `cfg.opts`,
  `cfg.paths`, `cfg.conf` (`Conf`), `cfg.caps` (`Capabilities`),
  `cfg.config_path`, `cfg.vars` and `cfg.params`. `compiler::load_configuration`
  reads it once; `Ctx::set_config` installs it, and from then on it is
  read-only (the `Rc` gives no `&mut`; unit tests change it before it is
  shared with `cfg_mut`). Code that needs only the configuration takes
  `&Config` (`valid_tables`, `init_chains`).
* `vars`: the reader's variables, seeded from `cfg.vars` by `set_config`;
  `?SET` and the zones (`$FW`) change them. `act` (`ActParams`) holds the
  parameters of the action being expanded (`$1`, `@chain`, ...).
* `reader` (the open file and preprocessor state) and `location` (the file
  and line being processed, with its INCLUDE, macro and action frames;
  attached to errors by `ctx.err(...)` and, for errors without one, by
  `ctx.locate` at the end of each stage, §6.9)
* `zones` (`Rc<ZoneModel>`, `zones.rs`): the ZoneModel stage.
  `compiler::determine_zone_model` builds it; `Ctx::set_zone_model`
  installs it, and from then on it is read-only (§6.4).
* `var_bases` (`VarBases`): the shell variable names of interfaces,
  seeded from `zones.var_bases` by `set_zone_model`; the tc and provider
  code, the common rules and the script stage give more names from it.
* `compiletime`: the local time of the compile in `ctime` form, read once
  from `sys` in `Ctx::new`. Every time stamp in the script and the previews
  uses it (`--test` omits all but the arptables preview's).

Helpers on `Ctx`: `set_config`, `set_zone_model`, `open_file`, `read`,
`read_line`, `push_open`/`pop_open` (a macro or action file),
`check_interface_name`, `err`, `warn`, `warn_once`, `locate` and `here`
(the diagnostics with the current position).

`RuleBuilder<'c>` is the RuleSet stage. It borrows the reading context as
`cx: &'c mut Ctx` (so its code reads `self.cx.cfg.conf`, `self.cx.zones`,
`self.cx.location`, ...) and owns what the rule files build:

* `chains` (the chain table), `rules` (`RulesState`), `prov`
  (`ProvState`) and `tc` (`TcState`);
* `rt` (`RuntimeVars`, `rtvars.rs`) and `ms` (`MatchState`,
  `domatch.rs`): plain fields. The match builders that record a variable,
  an ipset, an nfacct object, a switch or a hashlimit table take
  `&mut self`.

It forwards `open_file`, `read` (lines only), `read_item`,
`check_interface_name`, `err` and `warn` to the reading context;
the match builders' warnings go through `warn` too (§6.9).
`RuleBuilder::finish(tables)` returns the `RuleSet`: `chains`, `tables`
(in use, `filter` last), `rules`, `rt`, `ms`, `prov` and `tc`, read-only
from then on. The script stage reads it through the queries on its parts
(`rs.prov.iface_optional(&i)`, `rs.prov.optional_interfaces(&zones)`,
`rs.rt.have_global_variables(&caps)`, `rs.rt.used_address_variable(..)`,
`rs.rules.add_addresses_lines(..)`, `rtvars::rt_base(&zones, ..)`,
`rtvars::interface_gateway(..)`), which give what the recording builders
gave without recording anything.

### 6.2 Reader and preprocessor (`src/config/reader.rs`)

* `ConfigPath` is the `CONFIG_PATH` search list. `find_file` returns the first
  directory that has the file. The configuration directory comes first, then
  `/etc/shorewallng`, then `/usr/share/shorewallng`; for IPv6
  `/etc/shorewallng6`, `/usr/share/shorewallng/ipv6`, then
  `/usr/share/shorewallng`.
* `Reader::read(env, options)` returns `Item::Line`, `Item::Section` (with
  `DO_SECTION`, only while `section_allowed` is set) or `Item::Builtin`
  (`?BUILTIN name`, used by action files for actions implemented natively
  in `rules/actions.rs`).
* **Every item is handled.** Files that are not action files and have no
  sections read lines only: `Ctx::read_line` / `RuleBuilder::read` (and
  `RuleBuilder::read_line`, which also synchronizes the `?COMMENT`), through
  `Item::into_line`, which refuses `?BUILTIN` at its line ("?BUILTIN is only
  allowed in action files", `Rejected`). `shorewallng.conf` uses
  `into_line` directly. Only the rules and accounting files and the action
  bodies (actions, and the inline actions of the rules, mangle and snat
  files) read whole items (`Ctx::read`, `RuleBuilder::read_item`,
  `read_rule_item`) and match every kind (the inline actions of the mangle
  and snat files refuse `?BUILTIN`, `Unsupported`: the built-in actions are
  written for the filter table). `section_allowed` is set by the
  rules and accounting readers; `push_open` clears it for the macro or
  action it opens and `pop_open` restores it, so `?SECTION` reaches only
  those two loops and is an error anywhere else (an INCLUDEd file keeps
  it).
* The `ReadOpts` bits (`NORMAL_READ` is all of them, `PLAIN_READ` none)
  control comment stripping, continuation lines,
  `INCLUDE`, `?SECTION`, variable expansion and embedded shell
  (`?BEGIN SHELL`/`SHELL cmd`, which runs `/bin/sh` at compile time and
  reads its standard output as configuration lines).
* Directives: `?IF/?ELSIF/?ELSE/?ENDIF`, `?SET/?RESET`, `?FORMAT`,
  `?COMMENT`, `?ERROR/?WARNING/?INFO`, `?REQUIRE`. Expressions are parsed by
  `config/expr.rs` (a small Pratt parser; a value is false when it is the
  number 0, the empty string or the string `0`, and true otherwise).
  Variables are expanded by `config/vars.rs` (`$VAR`, `${VAR}`, `$1`, `@1`,
  `@{name}`).
* `config/columns.rs::split_line` splits a line into named columns. It
  handles `?FORMAT`, `column=value` pairs and `;;` inline matches.
  `split_list`, `split_paren_list`, `split_colon_list`, `split_paren_args` and
  `split_quoted_words` are list splitters with different rules for
  parentheses. `split_line` pads omitted columns with
  `-`, so an omitted column and a written `-` are the same; a pair
  `column=""` gives an empty value, which is not the same. `Split::take`
  turns the columns into `[Option<String>; N]` (`None` for `-`), and
  `split_column_list` splits a list column (PROTO) into `Option` elements
  (`-` elements are `None`, an omitted column is one `None`).

### 6.3 Options and capabilities

* Options are named by `enum Opt` (`config/optdesc.rs`), generated by a
  `macro_rules!` table of `Variant = "NAME", field: Type, kind, CLI|-`
  lines (IPTABLES and ARPTABLES are marked
  `Ipv4`, IP6TABLES `Ipv6`). The table gives `Opt::name()`, `from_name()`,
  `kind()`, `cli()` (the CLI reads it), `family()` and `Opt::ALL` (table
  order), and `struct Values`, one typed field per option. The `Kind`
  says what value the option takes: yes/no, tri-value, number of bits,
  log level and disposition carry their default, which `validate` takes
  from the table (`yes_no`, `check_trivalue`, `numeric_option`,
  `default_log_level`, `target_disposition`). A name as a string appears
  only in the table, in `REMOVED_OPTIONS` and where text names an option:
  the conf file, `$NAME` in expressions and the params reserved-name check
  (`RawConf::lookup`, which also applies the family).
* Removed options. `REMOVED_OPTIONS` (`config/migration.rs`) is the one list of
  the options shorewallng does not accept (eliminated, renamed and
  obsolete options: among them STARTUP_ENABLED, PAGER, the compiler and
  remote-command options, PKTTYPE, FAST_STOP, LOGFILE, STARTUP_LOG,
  LOG_VERBOSITY, DISABLE_IPV6, DELAYBLACKLISTLOAD, DYNAMIC_ZONES,
  RFC1918_STRICT, USE_ACTIONS and the old name of SHOREWALLNG_SHELL),
  each with what replaces it (`{product}` is replaced by
  the family's product name). They
  are not in the option table. `read_conf_file` reports one as an error
  when `ConfigInput::compiling` is set (the compiler, and the CLI for the
  commands that compile: `check`, `compile`, `start`, `restart`, `reload`,
  `try`, `safe-*`); otherwise it is a warning, kept in `ConfFile::skipped`
  (the CLI prints it), and the line is skipped. shorewallng.conf(5) lists
  every one as rejected (`tests/man_xref.rs`).
* Unknown names. `RawConf::check_option_name` gives the option for a
  name, or the error: `Dropped` for a removed option, `Undefined` for any
  other name that is not an option of the family. Its message comes from
  `unknown_option_message`: "did you mean NAME?" for the closest option
  (`closest_option`: Levenshtein distance, ignoring case, at most 1 for
  names of up to five characters and otherwise a third of the length, at
  least 2; ties go to the alphabetically first), else the advice to put
  user variables in params or the environment. `read_conf_file` treats it
  exactly as a removed option: an error when compiling, else a warning in
  `ConfFile::skipped`.
* Strict reading. While `read_conf_file` reads the file, the options are a
  `RawConf`, whose `OptionSource::ignore_unknown_variables` is always
  false: IGNOREUNKNOWNVARIABLES takes effect only through the validated
  `Conf`, for the files read after `shorewallng.conf`, so an undefined
  variable in `shorewallng.conf` itself is always an error.
* Values. `read_conf_file` reads each value with `ConfValue::parse`
  (`config/mod.rs`): bare (no white space or quotes), `"..."` (`\"` is the
  only escape) or `'...'`; any other form is a `Syntax` error naming the
  option. Bare and double-quoted values are then expanded
  (`expand_variables`); single-quoted ones are kept as written. Quotes are
  parsed before expansion, so a quote in a variable's value is plain text.
  The params file has its own parser (`config/params.rs`).
* Variables and the environment (`config/environment.rs`, `config/vars.rs`).
  `ConfigInput::env` is the process environment (`System::environment`;
  the compiler and the CLI fill it). `read_conf_file` wraps it in an
  `Environment`, shared (`Rc`) by every copy of `Variables`. `Variables`
  holds its own map (the built-in variables, params, `?SET`) and asks the
  environment last (`from_environment`): `expand_variables` looks up the
  map, the action parameters, the options, then the environment;
  `evaluate_expression` the map, the options, the capabilities, then the
  environment. `environment::hidden` names what the environment never
  supplies to the configuration files: `BUILTINS` (CONFDIR, SHAREDIR,
  VARDIR, PRODUCT, CONFIG_PATH, FW, SW_DBL_IPSET, SW_DBL_TIMEOUT), every
  option name (either family) and every capability name. `?RESET` of a
  variable the environment has hides it until it is set again. The params
  parsers see the whole environment (`Environment::get_any`), below the
  built-in variables; a params variable counts as set only when the file
  creates it or changes its value, and only those are checked against the
  reserved names and exported (the shell fallback compares with the same
  shell run on `/dev/null`).
  Every lookup that reaches the environment is recorded (name and value, or
  not set); `Environment::note_shell` marks a compile that ran shell code
  (the params fallback in `get_configuration`, `?BEGIN SHELL`/`SHELL` in
  `Reader::embedded_shell`). `script::gen` puts the `EnvRecord` into the
  script's fourth line once the whole script is written
  (`record_environment`; nothing when the record is empty, so a
  configuration that reads no environment variable gives the same script
  as before). The CLI's `Life::uptodate` (AUTOMAKE) reads the line back
  (`script_is_stale`) and compares it with its own environment.
* Two stages. `RawConf` (`config/conf.rs`) is the file as read: the text of
  each option. `read_conf_file` produces it for both front ends; `$NAME`
  while the file is read, the params reserved-name check and the
  capability probe's program names use it. `Conf::validate(&raw, env)`
  turns it into a `Conf`: the typed `Values` (`Conf` dereferences to them,
  so `conf.fastaccept` is a `bool`, `conf.tc_bits` a `u32`,
  `conf.log_martians` a `TriValue`, `conf.tc_enabled.value` a `TcEnabled`),
  with defaults filled in, plus `conf.globals` (`Globals`: marks and masks,
  log tags, the dynamic blacklist flags `DblFlags`, ...). Text options (paths, programs,
  log levels, dispositions, ...) are `String`s, as written or normalized.
  The compiler reads only the fields; there is no access by name.
* `conf.text(Opt::X)` (trait `OptionValue` in `config/values.rs`) formats a
  value back to its text: `Yes` or empty for yes/no,
  `on`/`off`/empty for a tri-value, numbers in decimal, and the written
  form where it is kept (`Spelled<T>`: AUTOMAKE's depth, MUTEX_TIMEOUT, the
  spelling of TC_ENABLED=Yes; CLAMPMSS and ROUTE_FILTER numbers). It is
  used where text is wanted: `$NAME` in expressions and other
  configuration files (through the `OptionSource` trait, which `RawConf`
  and `Conf` implement), `propagateconfig` and `restore_default_route` in
  the script. `option_text_is_todays_text` in `conf.rs` pins examples.
* `Conf::validate` checks the options in a fixed order, one
  group per step (`validate_options` lists them: `validate_loglimit`,
  `validate_forwarding`, `validate_aliases`, `validate_blacklist_states`,
  `validate_routing`, `validate_accounting`, `validate_log_levels`,
  `validate_tc`, ...). The order is significant: the first invalid value
  is the one reported, warnings come in that order, and later groups read
  values that earlier ones set. Put a new option in the group it belongs
  to, after the groups whose values it reads.
* `Conf::validate` sets a field by its `Opt` through `Values::slot_mut`
  (`Conf::set`, a typed setter); `optdesc.rs` checks that each kind has its
  type (`field_types_follow_the_kinds`).
* Capabilities are named by `enum Cap` (`config/capdesc.rs`), generated by a
  `macro_rules!` table of `Variant = "NAME", "Description"`. The table gives
  `Cap::name()`, `description()`, `from_name()` and `Cap::ALL` (table order).
  A name as a string appears only in that table and in the parsers of text
  that names capabilities: the capabilities file, `?REQUIRE`, and
  `$NAME`/`__NAME` in expressions (`Cap::from_name`).
* `Capabilities` (`config/capabilities.rs`) holds one value per `Cap`.
  `caps.have(Cap::X)` returns `bool`. A value that is not known is probed
  then, if a `LazyProbe` is attached (a capability the capabilities file did
  not list, as root; the entries are `OnceCell`s, filled through `&self`),
  and is otherwise absent. A lazy probe that fails is kept: `require`
  returns it, and the compiler reports it (`take_probe_failure`) in place
  of whatever the compile produced. The preprocessor uses
  `preprocessor_value` (below); a capability that answers itself goes
  through `have_known`, which is an error (`Rejected`) for a capability
  while `shorewallng.conf` is read: the capabilities are read or probed
  after that file, as they depend on its settings (BACKEND, CONFIG_PATH,
  the program paths).
  Helper aliases (`ftp` → `ftp-0`) are read with `helper_alias`.
  `caps.require` raises a configuration error that names the missing
  feature (the table's description). The
  capabilities file keeps its format: an unknown name in it is a warning.
  An on/off capability is stored in one form, `1` or empty
  (`caps.set_flag`), by the file reader and the probe alike, so `$NAME`
  and `__NAME` in a `?IF` give the same value either way; only the
  `Cap::is_value` ones (the two versions, NFT_VERSION, NFT_LOG_PREFIX_MAX)
  hold their text.
* What a configuration needs, and which form the compiler writes where a
  capability chooses it, is checked with `Capabilities::feature` and
  `require_feature` (`RuleBuilder::require_capability` uses it): with the
  iptables back end they read the capability itself; with BACKEND=nftables
  (`set_nftables_writer`, from the BACKEND setting) a feature that the
  nftables writer writes goes by nftables (`NFTABLES_FEATURES`): one that
  nftables always has (the tables, goto, port lists, per-address rate
  limits, logging, rule comments, REJECT with an ICMP type, the loopback
  interface match, ...) is there, one that needs a kernel module goes by
  its `NFT_` capability (connlimit: NFT_CONNLIMIT; address types:
  NFT_FIB). So the nftables output does not depend on the iptables
  capabilities, also on a host without iptables
  (`compiler::tests::nftables_output_does_not_depend_on_iptables`).
  The preprocessor's capability tests (`__NAME`, `$NAME`, `?REQUIRE`,
  `?COMMENT`) go through `Capabilities::preprocessor_value`, which answers
  the same feature (as `1` or empty) for a capability in
  `NFTABLES_FEATURES` with BACKEND=nftables, so the shipped Broadcast and
  Multicast actions (`__ADDRTYPE`) and the helper macros (`__CT_TARGET`)
  read the same with and without iptables
  (`reader::tests::capability_tests_answer_the_feature_of_the_back_end`).
  `have` itself and `show capabilities` do not depend on the back end.
* The capabilities cover both back ends. `Cap::group()` (`CapGroup`) says
  which part of the probe answers each one: `Iptables` (with
  IPTABLES_AVAILABLE), `Nftables` (the `NFT_` ones, with NFT_AVAILABLE),
  `Kernel` (the conntrack helpers), `Tool` (tc and ip alone) and
  `Compiler`. IPTABLES_AVAILABLE and NFT_AVAILABLE are written `Yes` or
  `None`. A capabilities file without the NFT_AVAILABLE line (written
  before the nftables capabilities existed) reads as iptables available
  and nftables not known (`Capabilities::lists_nftables`).
  `config/mod.rs::check_backend_capabilities` refuses a back end whose
  group is not available, and BACKEND=nftables with such an old file. The
  test fixtures in `tests/fixtures/capabilities/` are old files; the
  nftables runs of the tests append `nftables.capabilities` to them
  (`Case::nftables_capabilities_file`).
* The CLI reads `shorewallng.conf` with the same reader, in "CLI mode"
  (`cli/env.rs::get_config`): only the options the CLI needs, and no params
  or capabilities. `get_config` reads the `RawConf` (only the options
  marked `CLI` in the table, checked in debug builds) with the parsers of
  `config/values.rs` into the typed fields of `CliConf`. Where the CLI
  treats a value differently from the compiler, the field's type says so:
  `save_arptables`/`save_ipsets` keep an invalid value for `save`'s
  warning, `dynamic_blacklist` keeps an invalid value for the commands
  that use it, and `tc_disabled` is set only for a TC_ENABLED that is a
  yes/no value and No (`dump` then shows no traffic control).
* `config/values.rs` holds one parser per kind of value: yes/no (any case),
  the tri-value, AUTOMAKE (Yes, No, a depth or Recursive), numbers
  (`parse_numeric`, `parse_signed`: a leading `0` is octal and `0x`
  hexadecimal; every number of the configuration files that may be written
  in those forms goes through it, `domatch::numeric_value` included, and `octal_note` adds the octal hint to an error about `08`),
  the verbosity, MUTEX_TIMEOUT, and the program checks (`is_executable`,
  `resolve_program`), and DYNAMIC_BLACKLIST (`dynamic_blacklist`: the
  ipset form's options, set and fields; the log level is left to
  `Conf::validate`, which has the capabilities). `Conf::validate` and the
  CLI (`get_config`, `save`, the dynamic commands, `dump`) both call them,
  so a value the two sides read is accepted by the compiler's rules on
  both. The parsers only classify; defaults for empty values and the
  messages stay with each caller (`dynamic_blacklist` returns the
  compiler's message, which the CLI replaces with its own).
  VERBOSITY, which only the CLI reads, keeps the shell's forms
  (`cli_verbosity`).

### 6.4 Zone model (`src/zones.rs`)

`ZoneModel` holds `zones: IndexMap<String, Zone>` (in `order`, sub-zones first),
`interfaces: IndexMap<String, Interface>` (logical name; `physical` holds the
real device name), and `aliases` (physical name to logical name). A zone's
`hosts` map is *type → interface → `Vec<HostGroup>`*. A zone's type is a
`ZoneType` (`Firewall`, `Ip`, `Bport`, `Ipsec`, `Vserver`, `Loopback`,
`Local`); `ZoneModel::zone_type` gives `None` for an unknown zone. Interface and zone options are maps from option name to value.
A zone's `interfaces` and an interface's `zones` are `IndexSet`s (insertion
order). Names stay the keys for lookups from configuration text; a lookup
returns an `Option`. Code that looks a zone or an interface up and then
changes it holds a handle: `zone_id(name)` gives a `ZoneId`, and
`iface_id(name)` (logical name) or `lookup_id(name)` (logical or physical)
gives an `IfaceId`; `zone`/`zone_mut` and `iface`/`iface_mut` take the
handle. A handle is an index into the map and can only come from a
successful lookup (or `add_interface`); zones and interfaces are never
removed, so it stays valid. Do not `expect` a lookup by name: take the
handle once, or turn the miss into a located error.
`process_interface` checks every physical name (`check_physical_name`:
`[A-Za-z0-9._-]`, `+` only at the end, not `.` or `..`, at most 15
bytes), so interface names can be written into the script as they are.
The other files' interface columns are checked with
`Ctx::check_interface_name` (`RuleBuilder::check_interface_name`), through
`ZoneModel::interface_name_error`: a name defined in the interfaces file
passes (it was checked there; a logical name keeps its own rules), a name
matched by a wildcard entry is checked by the physical name it maps to,
and any other name as written. The callers are the INTERFACE columns
(tcdevices, tcinterfaces, providers and COPY, proxyarp/proxyndp and
EXTERNAL, routes DEVICE, rtrules SOURCE, maclist, nat, netmap, snat DEST,
ecn, arprules), the interface part of SOURCE/DEST (`verify_source_interface`,
`verify_dest_interface`), `&interface` address variables, and
`match_source_dev`/`match_dest_dev`, through which every interface match
passes. As a backstop `known_interface` does not return a wildcard match
whose physical name breaks the rule, so such a name is never known.

The model is built by the ZoneModel stage only: `determine_zones`,
`validate_interfaces_file` and `validate_hosts_file` fill a
`&mut ZoneModel` that `compiler::determine_zone_model` owns, and
`zone_report` adds `report`. Afterwards it is shared as `Rc<ZoneModel>`
and nothing changes it. What a later stage finds out about an interface
is kept in that stage's state and read through a helper:

| Fact (interface option) | Kept in | Read with |
|---|---|---|
| Made optional by the `optional` provider option (`optional`) | `ProvState::iface_optional` | `ProvState::iface_optional(&Interface)`, `ProvState::optional_interfaces(&ZoneModel)` (in the rule builder `self.iface_optional(&i)`, `self.optional_interfaces()`) |
| Option chain moved into the input/forward/output chain (`use_input_chain`, ...) | `RulesState::iface_chains` (`IfaceChain`) | `use_forward_chain`, `use_interface_chain` (`rules/matrix.rs`) |
| Variable names given later (`var_base`) | `Ctx::var_bases` (continues `ZoneModel::var_bases`) | `ctx.var_bases.var_base(name)` |
| Ipsets of the tc filters (`add_ipset`) | `TcState::ipsets` | `script::ipsets::all_ipsets` (with `ZoneModel::ipsets`) |

Do not test `i.opt("optional")` directly: use `iface_optional(&i)`.

### 6.5 Chain table (`src/chains/`)

* `Chains::arena` (private), addressed by `ChainId`. `ChainId` is a newtype
  with no arithmetic and no public constructor: only `Chains` makes one,
  when it creates a chain, so any `ChainId` names an existing chain. There
  is a name index per `Table` (`Raw`, `Nat`, `Mangle`, `Filter`). Chains are
  never removed from the arena: a deleted chain is unreferenced and skipped.
  `ExpandArgs` has no `Default` (it would invent a chain);
  `ExpandArgs::new(chain)` gives the empty arguments for a chain.
* A chain refers to another chain only by `ChainId`: `references` (the
  referring chain -> number of jumps, in first-jump order), `policychain`
  (`Option<ChainId>`) and `logchains`. Names are for the per-table index
  (finding a chain from configuration text or a rule's target) and for
  output. A rule names the chain it jumps to (`Rule::target.name()`); the
  optimizer resolves it through the index. When optimizer level 8
  combines identical chains, each absorbed chain is gone at once: it
  absorbs nothing more and is not absorbed again, so the chain that
  absorbed it holds the rules for good (only a later round can absorb that
  one in turn). The jumps to the absorbed chain move to the absorbing chain
  (`replace_references`), the absorbed chain's own jumps leave the
  `references` of their targets, and every `policychain` naming it is set
  to the absorbing chain. Renames (`~comb<n>`, only for chains that
  absorbed others; numbered from 0 in each table) change the index only,
  so ids stay valid. `Chains::renamed` keeps, for every table, each old
  name mapped to the name of the chain that holds its rules now, following
  later rounds; `rules_chain()` reads the filter table's.
* The chains that something refers to by name after the compile are left
  as they are by the optimizer: `optimize::is_kept_chain` (the names of
  `KEPT_CHAINS`: `logdrop`, `logreject`, `reject`, `dynamic`, `UPnP`,
  `forwardUPnP`, `MINIUPNPD-POSTROUTING`, `SHOREWALLNG`; and the prefix of
  `KEPT_CHAIN_PREFIXES`, `DOCKER`). `optimize_ruleset` first gives them
  `DONT_DELETE | DONT_MOVE | DONT_OPTIMIZE` (`keep_special_chains`), which
  keeps level 4 from deleting them, copying or folding their rules into
  the chains that jump to them, or replacing them by their only rule, and
  level 8 leaves them out of its list, so they neither absorb nor are
  absorbed (and so are never renamed). Level 16 and the nftables back end's
  rule merge (`backend/nftables/merge.rs`) still change the rules inside
  them, except the `dynamic` chain's, which the nftables merge leaves
  alone; neither changes chains. `optimize_level0`, which runs before the
  optimizer, still removes them when nothing jumps to them.
* `Chain` holds what every chain has: `rules: Vec<Rule>`, reference counts
  (`references`), optimization flags (`optflags: OptFlags`:
  `DONT_OPTIMIZE`, `DONT_DELETE`, `DONT_MOVE`, ...), the `expand_rule`
  restriction (`Restriction`), the log name and counters, `logchains`,
  `filtered` and `blacklistsection`. The data that only one kind of chain
  has is in `kind: ChainKind`, so a chain cannot carry the data of a kind
  it is not:
  * `Plain`: no data (interface, exclusion, logging, `@` SYN-flood,
    section chains, ...).
  * `Builtin(BuiltinChain)`: the netfilter policy, the raw-table insert
    position (`Chains::next_insert`) and the mangle chain number.
  * `Rules(Box<RulesChain>)`: a zone-to-zone chain: the zones of its rules,
    the finished sections, the tunnel insert position (`newpos`), the zone
    pair's `policy` and `policychain`, and `policy_chain:
    Option<PolicyChain>` when it is a policy chain (provisional, wild,
    audit, log level, default actions, and the SYN-flood limit, chain and
    log name in `Option<Synflood>`).
  * `Action(ActionChain)`: the normalized action and the mangle chains it
    may be used from (`allowedchains`).
  * `Accounting(AccountingChain)`: the IPSEC direction, and a mangle chain
    number when ACCOUNTING_TABLE=mangle and the chain has the name of a
    numbered mangle chain (`setup_tc` numbers whatever chain has the name).
  * `Mangle(MangleChains)`: a numbered mangle chain (`tcpre`, `tcout`, ...).
  * `Manual`: made by `new_manual_chain`.

  The accessors (`policy()`, `policychain()`, `as_rules()`, `as_policy()`,
  `synflood()`, `as_action()`, `as_accounting()`, `chainnumber()`) return
  `None` for a chain of another kind; callers that know the kind use a
  helper with an `// invariant` panic (`Chains::next_insert`,
  `set_builtin_policy`, `RuleBuilder::acct`). A chain is created with its kind
  (`Chains::new_chain_of_kind`; `new_chain` makes a `Plain` one). A zone
  pair's rules go to whatever chain has the pair's name, so
  `Chains::rules_mut` turns a `Plain` chain into a rules chain (and is an
  internal error for other kinds); `ensure_mangle_chain_n` does the same
  for a numbered mangle chain. Optimizer level 8 gives a combining chain
  the policy of a chain it absorbs; a combining chain of another kind then
  becomes a rules chain (`rules_chain()` of that zone pair now finds it, and
  the data of its old kind is used only before the optimizer runs).
* `Rule` has `matches: Vec<Match>`, `jump: Option<Jump>`, `target: Target`,
  `comment`, and `cmd`. When `cmd` is set, the rule is a
  literal shell line that the emitter writes in place of a rule; this is how
  run-time conditionals are expressed. `logprefix` marks a LOG/NFLOG/LOGMARK
  rule (made by `logging.rs`) whose log prefix is built from the
  configuration, so the script writes it literally (`emit::log_prefix`); a
  prefix in the configuration's iptables text keeps its shell expansions.
  It is not part of the target, so rules compare by their target alone; the
  optimizer carries it with the target.
* `Target` (`chains/targettypes.rs`) says what a rule does with a packet:
  `None` (no target), `Chain(name)` (a chain, or a target without options
  that is not built in), a typed target for every builtin target the
  compiler writes (`Accept`, `Drop`, `Return`, `Reject`, `Log`, `Nflog`,
  `Ulog`, `Logmark` with their options and log prefix, `Mark`, `Connmark`,
  the NAT targets, `Ct`, `Set`, ...), and `Text { name, opts }` for the
  rest (the options as the configuration's iptables text gives them). As
  with matches, values are kept as written and options that may repeat are
  kept in order. Builders pass iptables text to `add_ijump`; `new_rule`
  calls `Target::read(name, opts)`, which keeps the typed form
  (`chains/targetargs.rs`) only when `emit::target_args` writes it back as
  the same text, so a target is a function of its text and the optimizer's
  comparisons are those of the text. `Target::renamed` gives the target
  under another name with the same options (chain renames, references
  replaced by the optimizer). A unit test reads the target of every rule of
  the golden previews and checks that each is typed
  (`chains/targets_corpus_tests.rs`).
* `Match` (`chains/matches.rs`) is one of `Header { opt, invert, value,
  tcp }` (`-p`, `-s`, `-d`, `-i`, `-o`, `--dport`, `--sport`,
  `--icmp-type`, `--icmpv6-type`; `tcp` holds the tests of the TCP header
  written after the value, as in `-p 6 --syn` or `--dport 81 ! --tcp-flags
  FIN,SYN,RST,ACK SYN`), `Conntrack { field, invert, value }` (one field of
  the connection tracking entry, `-m conntrack [!] --ctstate ...`, which
  `add_match` merges as an option of its own), `CtTests` (a conntrack
  match with several fields), a typed match for every other module the
  compiler writes (`State`, `Mark` for `mark` and `connmark`, `Multiport`,
  `AddrType`, `Policy`, `Set`, `Recent`, `HashLimit`, `Limit`, `Comment`,
  `Tcp`, `Iface`, `Mac`, `ConnLimit`, `Time`, `Owner`, `Tos`, `ConnBytes`,
  `Helper`, `Length`, `Ipv6Header`, `Statistic`, `Condition`, `Dscp`,
  `Nfacct`, `Physdev`, `IpRange`, `GeoIp`, `TcpMss`, `Realm`, `Socket`,
  `RpFilter`, `Ipp2p`, `Ttl`, `HopLimit`), and `Module { module, args }` (a
  module that only the configuration's iptables text names, such as `u32`,
  the arguments as text). The typed values (`chains/matchtypes.rs`) say
  what is tested, not how a back end writes it; values from the
  configuration are kept as written, since they may be shell variables.
  Each module match holds its options in order, so a repeated option and
  the order written are kept. `Match::module` (and so `Match::of` and
  `transform`) gives the typed form when the module's arguments read as one
  (`chains/modargs.rs`) and are written back as the same text; other
  arguments stay `Module`. `emit::module_args` writes the typed forms as
  iptables text. A unit test reads every rule of the golden previews back
  and checks that each is written back as it was and that every match is
  typed (`chains/matches_corpus_tests.rs`, counting with `chains/census.rs`).
  `opt_key()` is the key under which a rule keeps an option: `add_match` merges options of
  the same key by their type (`OptType`) and compares typed matches; the
  merges that only iptables text has (a module repeated without KLUDGEFREE,
  the states of `-m state`) are `emit::join_text`. The optimizer compares
  rules by keys and typed matches (`key_view`, the rule digests);
  `key()` and `value_text()` give that key and the option's value as text, for the
  port lists of the level 16 merge and the log chains. `MatchSeq` holds a
  rule's matches before the merge, and `transform` parses configuration
  text. A long port list or ICMP type
  list is split by `add_rule_expandports`.
* Main operations: `new_chain`, `ensure_chain`, `add_ijump(from, Jump, to,
  matches)`, `insert_ijump`, `add_commands`, `add_reference` /
  `delete_reference`, `move_rules`, and `delete_chain_and_references`.
* `expand.rs::expand_rule` is the shared way to turn SOURCE/DEST/ORIGINAL
  DEST into rules (`ExpandArgs`).
* `logging.rs` builds LOG/NFLOG rules with prefixes and the rate limit.
* `names.rs` generates chain names (`zone_forward_chain`, ...).
* `optimize.rs` contains optimizer levels 4, 8 and 16 (empty and short chains,
  identical chains, duplicate rules, and port/state merging).
* `emit.rs` renders rules (`format_rule`) and the preview.
* `heredoc.rs` writes the iptables-restore input as here-document text with
  shell commands between the parts (`Load`: `enter_cat`/`enter_cmd`/
  `ensure_*` and the table loop). The preview (`emit.rs`) and the script
  (`script/gen.rs`, the start and stop rulesets) are its two `Sink`s; each
  supplies its opening and closing lines and its indentation.
* **Configuration text in the ruleset.** The ruleset here-documents stay
  unquoted, because the rule text needs run-time expansion
  (`$SW_ETH0_ADDRESS`, `$address`, `${WEBPORT}`, `$g_sha1sum1`). The two
  parts that are text from the configuration, the rule comment and the log
  prefix, are escaped instead: `format_rule(chain, rule, Quote)` writes them
  through `heredoc::literal`, which for `Quote::Script` applies
  iptables-restore quoting (`"` and `\` get a backslash) and then
  `quote::heredoc_inner` (`\`, `$`, back-quote). `Quote::Raw` (the preview,
  rule digests) writes them as they are. A rule inside a run-time loop is an
  `echo "..." >&3` line (the whole line's `"` escaped as well); when its
  comment or log prefix has a `"`, a backslash or a run of eight spaces, it
  becomes `printf '%s\n' "..." >&3`, written with `Sink::literal_command`,
  because dash's `echo` interprets backslashes and `Writer::emit` turns
  eight spaces into a tab.
* **Raw iptables text** (the text after `;;`, and `IPTABLES(...)`/
  `IP6TABLES(...)`) is not escaped: it is iptables syntax and may need
  run-time expansion. `config/columns.rs::check_raw_iptables` refuses `$(`,
  back-quotes, unbalanced quotes (shell-style: inside double quotes a
  backslash escapes the next character) and a backslash at the end.
  `split_line` applies it to the `;;` text and to every column of a line
  that starts with `IPTABLES(`/`IP6TABLES(` (the only lines whose columns may
  hold `"`, back-quotes and backslashes), and the IPTABLES targets of the
  rules, mangle and conntrack files apply it to their target text (which a
  macro parameter can also supply, and whose trailing backslash the column
  check cannot see). The line has been through variable expansion by then,
  so `$NAME`/`${NAME}` are already replaced; any other `$` form without `(`
  is left for the shell, as before.

### 6.6 Actions and macros (`src/rules/actions.rs`)

* `share/actions.std` (and a user `actions` file) declares actions and their
  options (`inline`, `noinline`, `builtin`, `proto=`, `section`, ...). Action
  bodies are in `share/Actions/action.<Name>`; macros are in
  `share/Macros/macro.<Name>`.
* A non-inline action is compiled once per distinct normalized
  `action:level:tag(params)` tuple into its own chain
  (`RulesState::usedactions`).
* Parameters are a stack: `push_action_params`/`pop_action_params` and
  `ActParams`. `@1`, `$1`, `@chain` and `@disposition` are expanded by
  `config/vars.rs`.
* Action files containing `?BUILTIN <name>` are implemented in Rust
  (`builtin_action`: Broadcast, Multicast, DropSmurfs, Limit, AutoBL,
  forwardUPnP, IfEvent, SetEvent and ResetEvent).

### 6.7 Script generation (`src/script/`)

* `Writer` (`writer.rs`) is an indenting text buffer. `emit` turns each 8
  columns of indentation into a tab. `copy`/`copy_runtime_file` include runtime files and
  handle `?if __IPV4`-style family filtering.
* `gen.rs` contains one function for each part of the script (section 5.2).
  `gen::generate` returns a `Script`: the text and the `Origin` of every
  line copied from a file (user exits, INCLUDEd files, lib.private,
  lib.common). `Writer::copy_user_exit_with`/`copy_runtime_file` record them.
* **Quoting (`quote.rs`).** Every configuration value that is not checked
  against a strict grammar reaches the script through `quote.rs`:
  `shell_word` (a bare word when it only has `[A-Za-z0-9_@%+=:,./-]`, else
  single quotes), `shell_quote`, `dq_literal` (`NAME="value"` unless the
  value has `"`, `$`, back-quote or backslash), `param_default` (the
  `[ -n "${NAME:=value}" ]` line, or `[ -n "$NAME" ] || NAME='value'` for a
  value with `"`, `$`, a back-quote, a backslash, `}` or `'`), and
  `sq_inner`/`dq_inner` for text inside an
  existing quoted string. Ordinary values keep the script's old form. Write
  an assignment that carries a value with `Writer::emit_literal`, which,
  unlike `emit`, does not re-indent the text after a newline or turn its
  spaces into tabs. Run-time expressions (`$SW_ETH0_ADDRESS`, `$set`) are
  never quoted. Interface names, addresses, numbers, provider and zone
  names are validated where they are read and are written as they are; the
  ruleset text (comments, log prefixes) is escaped in `chains/heredoc.rs`
  (section 6.5).
  The state-file here-documents (`zones`, `policies`, `marks`,
  `proxyarp`/`proxyndp`) use a quoted delimiter (`<< '__EOF__'`); the
  ruleset here-documents need run-time expansion and do not.
* Traffic shaping writes nothing while it reads its files: `tc/parse.rs`
  leaves typed data in `RuleBuilder::tc` (the filters as `TcFilter` values, the
  functions as `TcScript::functions`, the setup as `TcScript::setup`), and
  `tc/emit.rs` turns it into script text in the script stage. Providers do
  the same:
  `providers/parse.rs` leaves the providers, their rtrules and routes
  (`RtRule`, `Route`) and `Provider::script` in `RuleBuilder::prov`, and
  `providers/emit.rs` writes the provider functions and the provider part
  of `setup_routing_and_traffic_shaping()`. The run-time variables
  (addresses, gateways, MAC addresses), interface variable names and a
  capability check that the provider functions need are recorded by the
  reading stage, provider by provider, and kept in `Provider::script`, so
  the names are numbered and the errors reported in the order of the
  providers file.
* `rtvars.rs` records which run-time variables (for example
  `SW_ETH0_ADDRESS`) the ruleset needs, and generates the code that sets
  them in `detect_configuration()`.

### 6.8 The `System` trait (`src/system.rs`)

Every outside effect goes through `System`: running programs (`run`,
`run_sh`, `run_input`, `run_lines`), `which`, uid, host name, DNS, time,
the environment (`env`, `environment`), reading and writing files,
directory listings, and what standard error is (`stderr`: a terminal, and
its device and inode for JOURNAL_STREAM). `RealSystem::new()` uses the process
environment; `RealSystem::with_environment(vars)` uses exactly `vars` for
`env`, `environment`, `which` and every child process (the test harnesses
use it, and the CLI's lifecycle commands compile through it with their
own environment). The programs whose output is captured (`run`,
`run_input`, `run_lines`) get `LC_ALL=C`, except `date`; `run_sh` and the
generated script keep the inherited environment.
`FakeSystem` returns canned command outputs for unit tests, has a fixed
local time, a `stderr` field (not a terminal by default), and records
commands and writes in `log`.
`XtablesWait` is the one xtables-lock policy (`XtablesWait::DEFAULT`, 10
seconds): `XtablesWait::run` gives iptables `-w 10` when it accepts that,
and otherwise reruns the command through `System::run` every 100 ms while
`xtables_lock_conflict` holds (status 4 *and* the "holding the xtables
lock" message, since iptables-nft returns 4 for other problems too). The
capability probe (and its cleanup) and the CLI's `chain_exists` use it. A
few places still read files directly
with `std::fs` (for example `/etc/services` and `/etc/protocols` in
`ipaddrs.rs`, each parsed once per process into maps, and
`compiler::write_script`).

### 6.9 Diagnostics (`src/diag.rs`)

* `Error::Config { kind, msg, location }` is the normal error. `ErrorKind`
  is stable, so tests assert on the kind rather than the wording.
  `Rejected` is input refused on purpose (`BRIDGING=Yes`, `?BUILTIN`
  outside action files, a capability tested in `shorewallng.conf`);
  `Dropped` is a feature that was removed (embedded code other than shell,
  the removed options, the legacy files of step 2 in section 5.2, ULOG,
  `-e`/`-u`).
* `Error::Unsupported { feature, hint, location }` ("... is not supported
  yet") is only for valid input that shorewallng does not implement: the
  maclist option without ADDRTYPE, and directives other than
  `?if __IPV4/__IPV6`, `?else` and `?endif` in copied files (user exits,
  lib.private).
  `Error::Io` and `Error::Internal` also exist.
* **Locations are attached once.** `Ctx::location` is the position of the
  line being processed: `Ctx::read` sets it for each item it returns and
  clears it at the end of the file. Helpers return their errors without a
  location (`Error::config(kind, msg, None)`, or the error of a value
  parser as it is); each stage (`determine_zone_model`, `rule_set`,
  `script::gen::generate`) passes the errors that leave it through
  `Ctx::locate`, which fills only a missing location. `ctx.err(kind, msg)`
  locates at once; errors that belong elsewhere (the reader's directives,
  a copied user exit, `shorewallng.conf`) carry their own location.
* **Stacks.** `Location::stack` holds `Frame`s, outermost first, each with
  a `FrameKind`: `Include` (an INCLUDE line), `Macro(name)`,
  `Action(name)` or `Inline(name)` (the first line of the entry that uses
  it). The reader builds them (`Reader::location`, `line_location`);
  macros and actions are opened with `Ctx::push_open(kind, ...)`, and
  `Ctx::pop_open` goes back to the position of the using line. Shown
  innermost first: `macro.SSH:9 (macro SSH used at rules:48)`,
  `rules.inc:2 (included from rules:7)`.
* `Diag` prints `   WARNING: file:line: msg` and progress messages according
  to the verbosity. Every warning goes through its `Warnings` sink, which
  keeps each one as a `Warning` (location and message) in the order shown
  (`diag.warnings.lines()` in tests; `Diag::buffered` keeps the text).
  * `diag.warning(loc, msg)` shows a warning now; `ctx.warn(msg)` does so
    at the current position. The configuration readers call
    `diag.warning` themselves. `diag.warning_once` / `ctx.warn_once` skip
    a warning already shown at the same place, for a check that runs once
    per generated rule (IPv6 `icmp` with a type number, `proto.rs`).
    `diag.shown_by_caller(w)` records a warning that the caller printed
    itself: the lifecycle commands have shown the warnings about the
    settings that BACKEND=nftables ignores (`backend::ignored_options`,
    shown by `cli::env::get_config`) before they compile in-process, and
    `config::get_configuration` gives them with `warning_once`.
  * There is no other route: every warning is shown when its cause is
    read, at its location, so warnings appear between the progress
    messages of the file they are about. The chain table's "Log Prefix
    shortened" (`Chains::log_irule_limit`, which takes a `Here`: the
    diagnostics and the current position, `ctx.here()`) and the match
    builders' "Unmatchable TOS" and "The '..' ipset flag ..." (through
    `RuleBuilder::warn`) are shown at the rule that raises them, also in
    the script stage (`stoppedrules`). Whole-configuration warnings
    (empty zones, the provider load sum, an unreferenced accounting
    chain) have no location and are shown when the check runs.
  * The golden snapshot does not contain warnings or progress messages
    (§9); a test that cares about a warning asserts it.

### 6.10 Capability probing (`src/config/probe.rs`, `src/config/nftprobe.rs`)

* `determine_capabilities` probes every capability up front (no
  capabilities file; also `show capabilities` and `dump`), whatever
  BACKEND says: first `nftprobe::probe` (the `NFT_` capabilities, and the
  conntrack helpers when nft is usable), then the iptables `Prober` for
  what is still unknown. Without an iptables program, IPTABLES_AVAILABLE is
  None, the iptables group is empty and `probe_tools` probes the tc and ip
  capabilities alone. With BACKEND=nftables (`ProbeEnv::iptables_optional`,
  also for `LazyProbe` and `show capabilities`) an iptables program that
  does not work counts as none: one that cannot create the scratch chains
  with a state match (for example a link to a busybox without that applet,
  which OpenWrt leaves when the iptables packages are removed). With
  BACKEND=iptables that stays an error. The probe records why a group is None
  (`Capabilities::iptables_unusable`, `nft_unusable`) for the error of the
  back end that needs it.
* Each nftables check is one `nft --check '<commands>'`, the commands in
  one argument (no shell, no standard input), naming a table
  `shorewallng_probe`. The kernel checks the batch (loading modules) and
  discards it, so nothing is created and nothing needs removing; the
  iptables probe's `SignalBlock`/`Scratch` machinery is not needed there.
  The CLI's `show capabilities` reads the configuration with
  `get_config_without_iptables`, so that it also works without iptables.
* `LazyProbe`
  probes one capability that a capabilities file did not list, with
  scratch objects of its own, when `Capabilities::have` first needs it.
  Both go through a `Prober`.
* `Prober::start` blocks SIGINT, SIGTERM and SIGHUP (`SignalBlock`), finds
  out once whether iptables takes `-w SECONDS` (that is WAIT_OPTION), and
  creates `fooX<pid>` and `foo1X<pid>`. Every program runs through
  `System::run` with an argument vector; iptables through `XtablesWait`.
* A command that cannot get the xtables lock, or a stop signal that is
  pending after a command, sets `Prober::stop`: no further command runs, a
  result cut short is not stored, and `finish` returns the error after the
  cleanup. Dropping the `SignalBlock` (last) then delivers the signal.
* `Scratch` records every object before the command that creates it (a
  table's `fooX<pid>`, the ipset, the nfacct object) and is published in a
  registry. `Scratch::remove` is the one cleanup: the probe's end, its
  error paths and the panic hook (`remove_scratch_objects_before_exit`).
* The probe runs on the main thread with no other threads, so a signal
  sent to the process waits in the block; a unit test can only check the
  block itself (`SignalBlock::pending`), so the signal path is tested in
  `tests/kernel.rs`.

---

## 7. The CLI (`src/cli/`)

| File | Role |
|------|------|
| `args.rs` | The command-line parser: the option table `OPTIONS` (every global, compile/check and per-command option), `parse` (global and compile/check options, the command word), `command_options` (a command's own options), the usage text (`usage`, rendered from `OPTIONS` for the global and compile/check options, plus `COMMAND_LIST`; `compiler_usage` is its compile/check section, for `compile --help`), and the error hints for the replaced forms (`-v0` -> `--verbosity=0`, `nolock`, `co`/`ck`, a lone `-`, `-d`). `args_tests.rs` replays the command lines in `tests/fixtures/cli/corpus.txt` (the results of the earlier parsers, with every change and its reason). |
| `mod.rs` | The `COMMANDS` table (each command word and its `Kind`), `version_command`, `compiler_command` (`compile`/`check`), the dispatcher (`run_command`), `Output` (buffered standard output with an optional pager), and the exit statuses: `CliError` carries an `ExitKind` (`CliError::fatal` a failure, status 1; `CliError::usage` a usage error, 2), and `ExitKind::status` is the one mapping to a status (the table is in the `status` module's documentation; 70, `status::INTERNAL_ERROR`, is a panic, set only by `panic_hook`). `ExitKind::of` classifies a compiler `Error`, `args::compiler_arg_error_kind` a compile/check command-line error, `failure_status` a generated script's status (0, else 1), and `own_status` a status that is passed on (`run`, `call`, `iptrace`). Usage text that follows a usage error goes to standard error; `help` prints it on standard output. |
| `env.rs` | `CliEnv` (paths, `VARDIR`, the `vardir` file) and `CliConf` (the CLI-mode view of `shorewallng.conf`, typed: verbosity, `AUTOMAKE`, `LOCKFILE`, tool paths, `SAVE_*`, `DYNAMIC_BLACKLIST`, ..., and the pager, from the `PAGER` environment variable: `resolve_pager`). `get_config` says whether the command compiles, which makes a removed option or an unknown name an error rather than a warning. As root, `check_vardir` makes a missing VARDIR with mode 0700 and refuses one that is not root's or that group or others can write (the lifecycle commands, `dump`, `version -a`, `compile` to `$VARDIR/firewall`), and `config_dir_warnings` gives the warnings about the configuration directory and its files that others can write, for the commands that compile. |
| `switch.rs` | The check that `start`, `restart`, `reload`, `restore`, `try` and `safe-*` make before they change anything: with `BACKEND=nftables`, no rules in the legacy iptables tables and no chain `shorewallng` in iptables-nft's `filter` table; with `BACKEND=iptables`, no nftables table `shorewallng`. The error says to run `clear` with the old setting. |
| `lifecycle.rs` | `start`, `stop`, `clear`, `reset`, `restart`, `reload`, `save`, `restore`, `forget`, `savesets`, `enable`/`disable`/`reenable`, `run`, `call`, `status`, `try`, `safe-*`. Uses the `uptodate` check for `AUTOMAKE` (file times, then the environment record in the script's header: `config::environment::script_is_stale`; at verbosity 1 or more it says why it recompiles), takes the lock, compiles in-process to `$VARDIR/.start` (or `.restart`/`.reload`) and runs the script under it (`try` and `safe-*` take it before they check whether the firewall is running). The generated script takes the lock itself only for `enable`/`disable`/`reenable`/`up`/`down`, which the CLI runs without holding it. `command_line` checks the options and operands before the root check, so a usage error is status 2 for everyone; the commands get the parsed options. `run` makes an `ErrorLog` (`syslog.rs`) and `dispatch` runs the command; the compiler's errors and the command's error also go through it, and the runner sets SW_SYSLOG_ERRORS for the script when it is on. `mylogger` runs logger(1) through `System`, found in the configuration's PATH. |
| `script.rs` | `Runner`: runs a generated script as `$SHOREWALLNG_SHELL script -[flags]V <verbosity> [-R restorefile] <command>`, with `VARDIR` and `PATH` set, and SW_SYSLOG_ERRORS=Yes when `syslog_errors` is set (removed otherwise), which makes the script's `startup_error` and `fatal_error` send their message to the system log. |
| `syslog.rs` | Errors to the system log: `stderr_is_kept` (standard error is a terminal, or the stream that JOURNAL_STREAM names) and `ErrorLog`, on for `start`, `restart` and `reload` when standard error is not kept; it runs `logger -p daemon.err -t <product> "ERROR: <message>"`, found in the process PATH. |
| `lock.rs` | The lock shared with the generated script's `mutex_on`. Uses a PID file, or `flock(2)` when `lock` in `PATH` is a symbolic link (busybox). PID form: the PID is written to `<lockfile>.<pid>` (O_EXCL) and `link(2)`ed to the lock file name, so the file is never seen empty; while waiting, a file with a dead PID is removed after re-reading the same inode and PID, an empty (or `0`) file only if unchanged after `GRACE` (1 s); the checks and removals are serialised between CLIs by a flock on the lock directory. flock form: the file is never removed or judged from its contents; after the flock is granted the open file must still be the one at the path. When MUTEX_TIMEOUT runs out: "Can't lock <file>" (status 1). `remove_files_before_exit` (async-signal-safe: open, fstat, read, close, unlink) removes `<lockfile>.<pid>` and the held PID lock file, the latter only if it is still the inode this process linked and holds its PID; both are registered (`HELD`, `PREPARED`) before the file can exist. It runs from the SIGINT/SIGTERM/SIGHUP handler (`release_on_signals`, installed before the lock is taken) and from the panic hook. |
| `panic_hook.rs` | The panic hook installed by `main`: prints `   ERROR: internal error: <message> at <file>:<line> (please report)`, removes the probe's scratch objects (`config::probe::remove_scratch_objects_before_exit`, the probe's own `Scratch::remove`) and the lock files (`lock::remove_files_before_exit`), and exits 70. The release build keeps `panic = "abort"`, so no `Drop` runs on a panic; the hook does that cleanup. |
| `report.rs` | `Rep`, the context shared by the reporting commands, and pure text filters over tool output. |
| `nft.rs` | The reports with `BACKEND=nftables`: `list` prints shorewallng's table as `nft list table` prints it, or the chains of one iptables table or the chains asked for (which chains there are comes from `nft -j list chains`, read with `backend::nftables::listing`; the text is cut into its top-level objects); `-l` lists handles, `-b` keeps the rules whose counter has counted packets. Also `show bl` and `show nfacct` (the named counters), and `reset_chain_names`, which gives the script of this back end the chains' names in the table. `show`, `dump`, `logwatch` and `reset` call it where the iptables back end runs iptables; none of them needs an iptables program then (`get_config` asks for one only with `BACKEND=iptables`). |
| `show.rs`, `dump.rs`, `log.rs` | `show ...`, `dump`, `hits`, `logwatch`, and log reading: `setup_logread` finds the packet log (`--log-file`, then the journal, `logread` with a circular buffer, `/var/log/kern.log`, `messages`, `syslog`, then any `logread`) and returns a `LogReader` whose `name` the headings show. `dump`, `hits` and `logwatch` get their options parsed (in `mod.rs::report_command`, before the root check); `show` is a table of sub-commands (`SUBCOMMANDS` in `show.rs`): each row gives the checks made before the sub-command runs, in a fixed order (the minimum and maximum number of arguments, IPv4 only, a check of its own, root, the pager), and the function that runs it; anything else is a list of chain names. |
| `dynamic.rs` | `drop`/`reject`/`allow`/`blacklist`, `open`/`close`, `add`/`delete` (dynamic zones), `iptrace`/`noiptrace`. These run the tools directly with argument vectors (no shell). `check_arguments` makes the command-line checks before the root check. Every address argument (and each host of `add`/`delete`, the source and destination of `open`/`close`) must be an address, a network or a range of the family (`check_address`, with `ipaddrs::parse_addr`/`parse_tunnel_net`) before a command is built for it. With `BACKEND=nftables` the commands are those of `dynamic_nft.rs` (a child module), which changes shorewallng's table with nft, each command one transaction. nft reads its arguments as command text (`;` starts another command), so it runs only through the module's inner module `run`: a `Text` is made only by `Nft::text`, a template of the module's own with each value substituted and checked (`Val::Word`, letters, digits and `.:/-_`; `Val::Obj`, a name of the table; `Val::Body`, a rule body with no `;`, `#` or line break outside its quoted strings), and `Nft` holds the program privately. the rules that `drop`, `open` and `iptrace` add are written by `backend::nftables::command::rule_body` (the iptables arguments read as a rule of the configuration would be, then written by the nftables writer); a rule to delete is found by the form nft gives it: the rule is added to a scratch chain `cli/rule` (a name that no chain of the configuration can have, as `/` is escaped in theirs), read back with `nft -j list chain` (`backend::nftables::listing`), the chain deleted, and its statements without the counter compared with those of the rules of the chain (`RuleItem::uncounted`); the rule is deleted by its handle. `blacklist` adds the set element in a transaction that adds, deletes and adds it again, so that its timeout is the new one. |
| `addr.rs` | `ipcalc`, `iprange`, `ipdecimal`. |

Three hidden environment variables exist for tests:
`SHOREWALLNG_TEST_ANSWER` and `SHOREWALLNG_TEST_CLOCK` (`lifecycle.rs`)
replace the `safe-*` confirmation and the timeout clock, and
`SHOREWALLNG_TEST_ITERATIONS` (`log.rs`) stops `logwatch` after that many
screens. They are read through `lifecycle::test_hook`, which only a debug
build (`cfg(debug_assertions)`, the build of every test target) compiles to
read the environment; a release build ignores them. `docs/TESTING.md`
documents them.

---

## 8. Shipped data and packaging

* `share/actions.std`, `share/Actions/`, `share/Macros/` hold the standard
  actions and macros. Per-family differences use `?if __IPV4` /
  `?if __IPV6`. IPv6-only macros (`Ping`, `Trcrt`, `mDNS`, `mDNSbi`) are in
  `share/ipv6/Macros`; they are found only because the IPv6 `CONFIG_PATH`
  lists `${SHAREDIR}/shorewallng/ipv6` before `${SHAREDIR}/shorewallng`.
* `share/configfiles/ipv4|ipv6/` are installed into `/etc/shorewallng[6]` by
  `make install` (only when the directory does not exist yet) and by the
  packages.
* `share/Samples/` holds the one-, two- and three-interface and "Universal"
  examples for each family. The test cases `tests/cases/v4|v6-<sample>` (and
  their `-opt0` variants) are copies of them; a change to a sample's rules
  goes into those copies too, and shows in their snapshots.
* `share/runtime/` holds `lib.runtime`, `lib.common`, `prog.footer` and
  `lib.nftables` (the nftables back end's run-time functions). These
  are compiled into the binary and are not installed: `make install`, the
  `.deb` and the OpenWrt package leave `runtime/` out of
  `/usr/share/shorewallng`. The script names them without a path
  (`Functions imported from lib.common`). The first three are derived
  files and say so in a derivation and modification notice in their
  headers (listed in `tests/notices.txt`).
* `pkg/` holds the systemd units (`Type=oneshot`,
  `After=network-online.target`), the SysV init script, the defaults file,
  Debian packaging and OpenWrt packaging (the OpenWrt `vardir`
  file moves `VARDIR` to `/tmp/state`).
* `pkg/openwrt/Makefile` builds with the SDK's Rust toolchain and the
  release profile of `Cargo.toml`. OpenWrt's Rust build settings turn on
  unwinding and overflow checks for every Rust package; the Makefile sets
  `panic = "abort"` and no overflow checks again, so the OpenWrt binary
  behaves like the one of `make release` on a panic (the panic hook,
  status 70). Nothing unwinds with `panic = "abort"`, so the unwind
  tables (`.eh_frame`, `.eh_frame_hdr`, `.gcc_except_table`, and
  `.ARM.exidx` and `.ARM.extab` on 32-bit ARM) are left out at the link,
  with the linker script `pkg/openwrt/files/no-unwind.ld`; the Makefile
  says why they are not removed with `objcopy` afterwards.
* The Makefile supports both layouts of OpenWrt's Rust support. OpenWrt
  25.12 has Rust in the packages feed
  (`feeds/packages/lang/rust/rust-package.mk`, the host toolchain from
  `rust/host`, std linked statically). Snapshot SDKs have it in OpenWrt
  itself (`include/rust-package.mk`, a prebuilt host toolchain, the
  target's std from the package `libstd-rust`). The Makefile takes
  `include/rust-package.mk` when the SDK has it (`RUST_IN_OPENWRT`).
  There, std is linked dynamically (`libstd-<id>.so`, the SDK's default)
  and the package depends on `libstd-rust` through the SDK's
  `RUST_PKG_DEPENDS`. The SDK also builds every crate, std included, with
  `-Cpanic=immediate-abort`, which no package can turn off: a panic aborts
  at once, without the panic hook's report or status 70. The overrides
  above (no overflow checks, no unwind tables) apply to both layouts.
* The package build directory of every SDK is this repository
  (`USE_SOURCE_DIR`), so SDKs for different targets share `ipkg-install/`,
  the OpenWrt stamp files and `target/` (which has a directory per target
  triple). Each SDK's `package/shorewallng/compile` runs cargo again and
  installs its own binary before it packages it, so one SDK after another
  needs no cleaning, but never build with two SDKs at the same time.

### 8.1 Versions and the changelog

shorewallng uses Semantic Versioning (the README's "Versioning" section is
the policy users read). For a change, decide which part of the version it
needs:

* **Breaking (major version):** what a configuration file accepts or what
  it means (columns, the `-` placeholder, section syntax, option names,
  value syntax, a value that becomes an error, a value that means
  something else); a removed or renamed option, command or command-line
  option; an exit status; the commands and the state files of the compiled
  script (`$VARDIR/*`, the functions user exits call); the capabilities
  file format. The configuration format is stable throughout a major
  version.
* **Minor:** new options, commands, columns or values that no
  configuration used before, and deprecations. To remove an option or a
  command, first deprecate it in a minor version: it keeps working and
  warns (`diag::Diag::warning`), and the warning names what replaces it.
  The next major version removes it, and its message moves to
  `src/config/migration.rs` like the other removed options.
* **Patch:** bug fixes that change nothing above. A fix that changes what
  a configuration means is a breaking change, unless the old meaning
  contradicted the documentation.

Every change users can see gets an entry in `CHANGELOG.md` under the
version being prepared, with what to do when they must act. A deliberate
difference from the program shorewallng is derived from also goes into
`docs/DIFFERENCES.md` (and `docs/MIGRATION.md` when its users must act). The version is set in
`Cargo.toml` (and so `Cargo.lock`); `pkg/deb/changelog` must have the same
version (`make deb` checks it), and the OpenWrt package reads it from
`Cargo.toml`.

### 8.2 Publishing a release

`.github/workflows/release.yml` builds the release files on GitHub from
committed files only: the source archive, the Debian packages, the OpenWrt
packages (x86_64 only) and `SHA256SUMS`. To publish a version:

1. Set the version in `Cargo.toml`, `Cargo.lock` and `pkg/deb/changelog`,
   and finish its section in `CHANGELOG.md`. The workflow stops when they,
   or the tag, disagree.
2. Run `make test` and `make clippy`, and the opt-in tests the changes
   call for. The workflow runs only `make test` (through `make deb`), and
   without the private large test.
3. Commit and push `main`, then start the workflow by hand on `main`
   (Actions, "Release", "Run workflow"). This rehearsal builds everything
   and creates no release; the files are in the run's artifact
   `release-files`. It also fills the cache with the OpenWrt SDK's Rust
   toolchain, which otherwise takes hours to build. GitHub drops the cache
   after 7 days without use.
4. Tag the same commit and push the tag:

       git tag -a v1.2.3 -m "shorewallng 1.2.3"
       git push origin v1.2.3

5. The workflow creates a draft release. Check its files and notes on the
   repository's Releases page, then publish it.

The OpenWrt SDK's version, file name and checksum are at the top of the
workflow.

---

## 9. Tests

`docs/TESTING.md` is the overview: the tiers, how to run each, the
variables of the harnesses and how to add a case. This section describes
the harnesses themselves.

| Test | What it checks |
|------|----------------|
| Unit tests (`#[cfg(test)] mod tests` in most files; `cli/*_tests.rs`, `config/environment_tests.rs`, `chains/optimize_level8_tests.rs`, `chains/matches_corpus_tests.rs`, `chains/targets_corpus_tests.rs`) | Single functions. Many use `compiler::tests_support::case_ctx("v4-...")` to load a case configuration with `FakeSystem`. `config/environment_tests.rs` compiles copies of v4-two-interfaces with a given environment (where variables come from, the AUTOMAKE record, shell code). |
| `tests/golden.rs` (`make golden`) | **The exact-output net.** The script and the preview (or the error message) of every case, and the CLI's help texts and exit statuses, compared byte for byte with `tests/golden/` (section 9.1); the warnings each case must show, asserted from the `WARNINGS` table. The same outputs of every case with BACKEND=nftables go to a second snapshot, `tests/golden-nft/`. Also runs `sh -n`, `bash -n` and `busybox ash -n` on every generated script of both. |
| `tests/cli.rs` | Runs the real binary the way a user would (installed-path discovery, exit statuses). |
| `tests/addr_golden.rs` | `ipcalc`/`iprange`/`ipdecimal` on the command lines of `tests/fixtures/addresses/commands.txt`, exit status, output and error compared with the ones recorded there (`SW_GOLDEN_UPDATE=1` rewrites them). |
| `tests/addr_cases.rs` | The same commands against the independently computed answers of `tests/fixtures/addresses/cases.txt` (never rewritten from the binary); the cases marked as known failures run with `--ignored`. |
| `tests/man_xref.rs` | Every option and command documented in the man pages exists in the code, and the other way round; every command has a row in the exit-status table of shorewallng(8). |
| `tests/doc_refs.rs` | No source, test, documentation, packaging or build file refers to documents that are not in the repository (porting notes, task lists, work logs), and every module has a `//!` comment that describes it. In every scanned file, no line names the program shorewallng is derived from (also its IPv6 name), the language of its compiler or its last version number (`ORIGIN`), or uses that program's names for what shorewallng names after itself (`OLD_NAMES`: the started chain and its nftables form, the nat chain of DOCKER=Yes, the script's variables and functions, the option that names the shell, the generated hashlimit table names), except the notices listed in `tests/notices.txt`, links to shorewall.org (and the line introducing one), the files of `ORIGIN_FILES` (the migration hints `src/config/migration.rs`; the documents for users coming from that program, `README.md`, `CHANGELOG.md`, `docs/MIGRATION.md`, `docs/DIFFERENCES.md`; the Debian changelog and copyright files; the notice list and its check), the test-code lines of `ORIGIN_LINES` that write an original name as data, and the test input data of `origin_test_data` (the test cases' configurations and the recorded capabilities files and nft listings). |
| `tests/notices.rs` | Every licence and attribution notice listed in `tests/notices.txt` is still in its file, and every line that looks like a notice is listed (see "Notices" in `docs/TESTING.md`, and section 11). |
| `tests/largetest.rs` | Optional: a private real-world configuration in `largetest/` (git-ignored), compiled with both back ends and compared with the private reference that shorewallng wrote, `largetest/reference/` (`SW_LARGETEST_UPDATE=1` rewrites it); skips when absent. |
| `tests/kernel.rs`, `tests/lock.rs` (`make test-kernel`) | `#[ignore]`d. The CLI's command sequences (`cli_sequences_*`, `tests/support/sequences.rs`: lifecycle, `try`/`safe-*`, reporting and dynamic commands on five configurations; each transcript of exit statuses, outputs, kernel state, forwarding and VARDIR files compared with `tests/golden-kernel/<configuration>/<sequence>.txt`, which `SW_GOLDEN_UPDATE=1` rewrites; see `docs/TESTING.md`). Start and stop real scripts (and read rule comments and log prefixes back with `iptables-save`, and send loopback traffic through a loopback zone), follow BACKEND=nftables through the CLI (start, status, reload after changes by hand gives the table of a fresh start, the dynamic blacklist rules carried over, stop, reloads that nft refuses leave the stopped or the previous ruleset, clear; which tables each command of each family deletes, with DOCKER=Yes too; one transaction per load, seen by `nft monitor`; a switch of back end refused before anything changes; `save` and `restore`, `safe-restart` and `try` going back to the saved table, the configuration line named for a rule that nft refused, RESTOREFILE restored after a failure only when saved with nftables, ADMINISABSENTMINDED in the stopped ruleset; the dynamic commands, their rules and set elements kept over each load, the opens left out, `iptrace` seen by `nft monitor trace`) and test the lock inside `unshare -rnm`: interoperability with lib.common's `mutex_on`, two CLIs racing for an empty lock file (both forms), the flock form never removing the file, and the failure when MUTEX_TIMEOUT runs out, of the CLI and of `mutex_on` (both forms; the busybox `lock` stand-in supports `-n`). The capability probe: under a held xtables lock (iptables-legacy, `/run` private; waited for 3 s, a failure after 10 s), and killed with SIGTERM at five points (an iptables wrapper sends the signal; stand-in ipset and nfacct programs record their objects): nothing is left behind and the status is 143. The signal and panic cleanup is tested in the unit tests, which run the test binary itself as a child process (`lock::tests::a_signal_removes_only_our_files`, `panic_hook::tests::a_panic_cleans_up_and_exits_70`, through the test-only entry points `signal_child` and `panic_child`, which do nothing unless their environment variable is set). |
| `tests/nft.rs` (`make test-nft`) | `#[ignore]`d. The nftables output taken by nft, each step inside `unshare -rn`: every case that the nftables back end compiles is loaded by its script's `setup_netfilter` (and its stopped ruleset by `stop_firewall`), passes `nft --check`, and lists every chain, comment and log prefix; nft's JSON listing of each, read with `backend::nftables::listing`, agrees with the text listing (the outputs are kept in `target/tmp/nft-json/`, the source of the fixtures in `tests/fixtures/nft-json/`); every chain name of the golden previews, mapped, is declared and jumped to; comments and log prefixes at their length limits load as written and read back from the JSON listing. |
| `tests/packets.rs` (`make test-packets`) | Opt-in (a test binary with its own `main`, `harness = false` in `Cargo.toml`, which runs nothing without `--ignored`). Builds the network of a case's `topology` inside `unshare -rnm` (the firewall's namespace, one namespace per interface joined by a veth pair), starts the compiled script, and runs the probe helper (`tests/support/probe.rs`: the same binary started with `--probe-helper <spec>` inside the namespaces, `setns` per thread, sockets from `libc` and the standard library) to send TCP, UDP and ICMP echo probes between every pair of namespaces; one result line per probe (the sender's outcome and the arrivals with their addresses and ports). Checks that two runs agree and that deleting a loaded ACCEPT rule shows (with each back end), and that the case compiled with BACKEND=nftables gives the same lines as with iptables (`backends_agree`; a case the nftables back end does not compile yet is skipped), and that the dynamic commands, run through the CLI, change the results alike with both back ends (`dynamic_commands_are_seen`; the set forms with nftables only, `dynamic_sets_are_seen`). `differences` compares two runs of the same probes. |

A case directory contains `case.toml` (`family`, `capabilities`;
`environment` for the golden extra cases; `topology` for the packet tests,
read by `Case::topology` into `TopologyLink`s; `tests/golden.rs` refuses
any other key) and `config/` (a configuration directory). Capability
fixtures are in `tests/fixtures/capabilities/`.
`tests/support/cases.rs` lists the cases, reads `case.toml` (comments,
quoted and unquoted values, repeated keys such as `topology`) and
provides `root()`, `cases_dir()` and `share_parent()`. It is the only
`case.toml` reader in Rust: the integration tests include it with
`#[path = "support/cases.rs"] mod cases;`, and the unit tests use it as
`compiler::cases` (through `compiler::tests_support`). Its own tests are in
`tests/golden.rs`.

**A controlled environment.** The compiler and the CLI read the process
environment (shorewallng-params(5), "Where variables come from"), so the
tests give the code they test a controlled one, and no result depends on
the environment of whoever runs `make test`: `cases::test_environment(extra)`
is PATH from the test process (an option name, so the configuration files
cannot see it; the shells and tools need it) plus `extra`. That PATH starts
with `target/test-bin` (`cases::stub_bin`), whose `logger` stands in for
logger(1): it writes its arguments to the file named by
SW_TEST_LOGGER_FILE, if set, and never to the system log. No test may
reach the real logger or syslog; the unit tests run logger through
`FakeSystem`. The golden harness
compiles each case through `RealSystem::with_environment(case.environment())`
(`test_environment` plus the case's `environment = "NAME=value"` entries in
`case.toml`), the largetest harness through
`RealSystem::with_environment(test_environment(&[]))`; `tests/cli.rs`
starts the binary with `cases::hermetic(cmd)` (`env_clear` and
`test_environment`), and the command sequences of the kernel tests their
drivers with the same two calls; the golden CLI runs clear the environment and keep only PATH;
the unit tests use `FakeSystem` (its `environment`
map, empty unless a test fills it) or `RealSystem::with_environment`. Check
it with, for example, `env WAN_HAS_IP=1 NOT_SET=1 make golden`: nothing
changes. (`make test-kernel` runs with the caller's environment.) The
kernel tests run scripts and CLIs that find logger
through the configuration's PATH, so inside their mount namespace they
bind-mount the stand-in over every logger(1) in the usual directories
(`cases::stub_logger_mounts`).

Every test that compiles a case uses a copy: `ConfigCopy::new(dir)` (or
`Case::config_copy()`) copies the directory to `target/test-configs/` and
deletes the copy when it is dropped, `ConfigCopy::at(dir, to)` copies to a
fixed place (largetest, which keeps its old paths), and
`copy_config(from, to)` copies into a directory the test owns. The unit
tests get the same through `compiler::tests_support`: `case_ctx` returns a
`CaseCtx` (a `Ctx` that keeps its copy alive). The cases were written for
iptables and nftables is the default back end, so the main configuration
file of every case ends with `BACKEND=iptables` (`tests/golden.rs`
checks it, and that no case sets a removed option). For the nftables back
end, `Case::config_copy_nftables()` (and `case_ctx_nftables`) replaces
that line with `BACKEND=nftables` in the copy
(`ConfigCopy::set_backend`); `ConfigCopy::use_default_backend` blanks it
out for a compile with the default (the largetest nftables run). Both keep
the other lines' numbers.

### 9.1 The golden snapshot (`tests/golden.rs`)

The golden test compares the exact output with a snapshot that the project
owns. The snapshots are the reference for the compiler's behaviour: a
change that is meant to change it rewrites them, and reviewing the diff is
the review of the change. The kernel tests' transcripts
(`tests/golden-kernel/`) do the same for the CLI's command sequences, and
the large test's private reference for a large real configuration.

* **Inputs.** Every case in `tests/cases/` (the samples and a case per
  feature area), plus the cases in `tests/golden/extra/<name>/`
  (`case.toml` and `config/`) for particular inputs. `extra/broken` is a
  configuration that fails to compile after a warning;
  `extra/stoppedrules-ports` uses the rules files' port syntax in
  `stoppedrules`; `extra/quoting` has params and `shorewallng.conf` values
  with shell metacharacters, and the test also runs the script's params
  block alone with each shell and checks every variable against
  `QUOTING_PARAMS` in `tests/golden.rs`. `extra/comments` has rule
  comments and a LOGFORMAT with `"`, `$(...)`, `$VAR`, back-quotes,
  backslashes and runs of spaces; the test runs the ruleset lines that have
  a comment or log prefix through each shell and checks what
  iptables-restore would read (`COMMENTS`, `LOG_PREFIX_START`;
  `tests/support/restore_args.rs` splits a line as iptables does), and
  `make test-kernel` loads the script in a namespace and reads them back
  with `iptables-save`. `extra/ifname` fails on an invalid physical
  interface name, `extra/ifname-tcdevices` on an invalid tcdevices device
  (not in the interfaces file), `extra/ifname-wildcard` on a snat DEST
  that matches a wildcard interface but gives an invalid name,
  `extra/rawtext-inline` on `$(...)` after `;;` and
  `extra/rawtext-iptables` on a back-quote in `IPTABLES(...)`;
  `extra/rawtext-nft` has raw iptables text in spellings other than the
  compiler's own, and nftables text (`;;nft`, `NFT(...)`) in every file
  that takes it inside `?if $BACKEND eq 'nftables'`, and
  `extra/rawtext-untranslated` raw text that the nftables back end refuses
  (the previews of both are left out of the corpus tests of
  `chains/census.rs`, which want every match the compiler writes typed);
  `extra/builtin-conf` on `?BUILTIN` in
  `shorewallng.conf`, and `extra/builtin-inline` on `?BUILTIN` in an inline
  action used from the snat file. `extra/icmp-v6` has IPv6 `icmp` rules with type
  numbers and names and a CONFIG_PATH without the ipv6 share directory
  (the warnings of both). `extra/tc-u32`, `extra/tc-basic` and `extra/tc-shared`
  cover the traffic-shaping branches the feature cases do not: u32 filters
  that share a hash table, ICMP codes, SCTP ports, degenerate and non-leaf
  filters, basic filters with every combination of columns, an IFB device
  with `connmark`, tc functions next to provider functions, and
  TC_ENABLED=Shared with filters. `extra/providers-balance`,
  `extra/providers-fallback`, `extra/providers-v6` and `extra/providers-none`
  cover the provider branches the feature cases do not: balance and
  weighted fallback providers with and without a gateway, unweighted
  fallback (metric) routes, persistent rtrules and routes, DUPLICATE with
  and without COPY, shared interfaces with realms, tproxy and `local`
  providers, wildcard and optional interfaces, REQUIRE_INTERFACE,
  NULL_ROUTE_RFC1918, USE_DEFAULT_RT with and without balance providers,
  and no FWMARK_RT_MASK capability (the `full-nortmask` fixture).
  `extra/rule-branches` covers the branches of rule processing the
  feature cases do not (OPTIMIZE=1 wildcard rules skipped against their
  policy, a NONE policy, bridge ports, early inline matches, HELPER and
  REDIRECT in and out of actions, an action that sets a helper, NONAT
  through 1:1 NAT chains, trivial, marked and chained exclusions with
  run-time conditionals, a `destonly` source zone).
  `extra/conntrack-v2` has a FORMAT 2 conntrack file with every kind of
  ACTION, FASTACCEPT with state sections, and a nested zone whose parent
  has DNAT rules. `extra/accounting-ipsec`,
  `extra/accounting-ipsec-dir` and `extra/accounting-legacy-ipsec` cover the
  IPSEC column of sectioned and unsectioned accounting files (`-dir`: a
  bare direction in FORWARD and the values `yes`, `no`, `none`).
  `extra/snat-ipsec` has the snat IPSEC values `yes` and `no`.
  `extra/port-validator` has DNAT/REDIRECT server ports and tcfilters
  ports in hexadecimal, octal and as service names.
  `extra/rpfilter-reject` is the error for RPFILTER_DISPOSITION=REJECT. `extra/common-audit`, `extra/common-plain`,
  `extra/common-dbl` and `extra/common-dbl-drop` cover the common rules
  (audited and plain sfilter, rpfilter, smurfs and tcpflags dispositions,
  each kind of ipset and classic blacklisting with complex `nodbl` hosts,
  DHCP on an interface without a zone) and option values no other case
  uses (`common-plain` has a `shorewallng.conf` with only a few options,
  so the others take their defaults). `extra/log-tags` has a log tag on
  SFILTER_LOG_LEVEL and LOGALLNEW, which go into the log prefix as for the
  other log level options. `extra/snat-branches`,
  `extra/snat-v6` and `extra/mangle-branches` cover the snat and mangle
  branches the feature cases do not (DEST and IPSEC forms, entries that
  generate no rule, actions with a protocol, reused and with logjump; the
  nat-table designators, `$FW:address`, actions and USER in action bodies,
  and the builtin commands' parameter forms). `extra/zones-branches`,
  `extra/zones-plain` and `extra/zones-v6` cover the zones and interfaces
  branches the feature cases do not (zone marks with ZONE_BITS, loopback,
  nested ipsec and Bridge Port zones, the obsolete blacklist options, a
  FORMAT 1 interfaces file with broadcast addresses, with and without
  Address Type Match, dynamic nets, wildcard physical names, the interface
  name `+`, unmanaged and ignored interfaces); `extra/tc-classes` and
  `extra/tc-wide` the tcclasses branches (classes given by INTERFACE alone,
  with TC_BITS below and at 14, the rate warnings, `occurs` with a MARK,
  `limit` with `pfifo`, fq_codel with `ecn` and `noecn`);
  `extra/providers-branches` and `extra/zones-v6` the provider branches (an
  INTERFACE given by its physical name, DUPLICATE warnings, a persistent
  provider that is not optional, the address variable of an optional
  interface, an IPv6 gateway with a MAC address). `extra/loopback-zone`
  and `extra/loopback-zone-v6` have a loopback zone on `lo` with a nested
  loopback zone, `$FW` to `$FW` and `all` rules, and REDIRECT (and, for
  IPv4, conntrack) rules from the loopback zone; `make test-kernel` starts
  both and checks that loopback traffic follows their policies and rules.
  `extra/tc-v6-embedded` (u32) and `extra/tc-v6-embedded-basic` (basic)
  have IPv6 tcfilters on addresses with an IPv4 part and on IPv6 forms
  that only `std::net` parsing accepts (the first also has rules with them and a range
  whose bounds have an IPv4 part). `extra/ipsec-tunnel` and
  `extra/ipsec-tunnel-v6` have `tunnel-src`/`tunnel-dst` addresses and
  networks in the zones file and the snat and accounting IPSEC columns.
  `extra/level8-chains` and `extra/level8-nat` combine three identical
  chains at OPTIMIZE=8: policy chains and the zone-to-firewall chains that
  become identical with them, and the same DNAT chain from three zones in
  the nat table with the filter chains it leads to. `tests/golden.rs`
  also has their nat and filter tables and policy listing written out by
  hand (`level8_*`), and `src/chains/optimize_level8_tests.rs` checks the
  chain table itself: the surviving chain, reference counts, policy
  chains and the record of renamed chains in each table.
  `extra/environment` is compiled with the environment of its `case.toml`:
  a rule switched by `?IF $WAN_HAS_IP`, a port from the environment through
  params, an address used directly, a variable tested but set nowhere, and
  an option and a built-in variable set in the environment that the
  configuration does not see; its script's fourth line is the environment
  record. `extra/params-shell` has a params file that needs the shell and a
  `?BEGIN SHELL` block (the script is marked as always recompiled).
  `extra/matches-mixed` puts many kinds of match in one rule (with raw
  iptables text after `;;`, in macros, actions, inline actions and the
  other rule files), so that the merge of repeated options
  (`MatchSeq::merge`, `add_match`) runs in every order;
  `extra/matches-mixed-nokludge` has the same configuration without
  KLUDGEFREE (the `full-nokludge` fixture), `extra/matches-mixed-opt` with
  OPTIMIZE=All, and `extra/matches-mixed-v6` has the IPv6 forms.
  `extra/rules-omitted`, `extra/rules-omitted-v6`, `extra/snat-omitted`,
  `extra/mangle-omitted`, `extra/providers-omitted` and `extra/tc-omitted`
  have omitted (`-`) and empty (`column=""`) columns in those files and in
  the bodies of macros, actions and inline actions (section 11).
* **What is compared.** For each case, through the library (`--test`, the
  case's capabilities fixture, the repository's `share/`): `preview` (`check -r`) and `script` (`compile`).
  A run that fails stores its message in `error.preview` / `error.script`
  instead. Warnings and progress messages are not stored, so a change in
  their order does not touch the snapshot. Instead, `WARNINGS` in
  `tests/golden.rs` lists the warnings each case must show (the full line
  after `WARNING: `, location included, normalized as below), in any order,
  in both runs or only in `compile` (the stopped firewall's rules); add a
  row when a case is added for a warning.
  The files are in `tests/golden/<case>/` and
  `tests/golden/extra/<name>/expected/`. For the CLI, `tests/golden/cli/`
  holds the output of `help`, `--help`, `compile --help`, `check --help`,
  `--version`, `-V`, `version` and others, and `status.txt`, a table of
  exit statuses with the first lines of output for about 80 command lines
  (the table is skipped when the tests run as root). The CLI runs with an
  empty environment except `PATH`, and with an rc file that puts CONFDIR and
  VARLIB under `target/golden-cli`.
* **Normalization**, and nothing else: the case's configuration directory
  becomes `@CFG@`, the repository root `@ROOT@`, the crate version
  `@VERSION@` (where it stands alone), and the two
  runtime libraries copied into each script (lib.runtime and lib.common)
  become one `# @IMPORTED@ ...: N lines, SHA-1 ...` line each. A change to
  `share/runtime/lib.runtime` or `lib.common` therefore shows only as a new
  hash.
* **Shell syntax.** Every generated script (un-normalized, in
  `target/tmp/golden-scripts/`) must pass `/bin/sh -n` (dash), `bash -n`
  and `busybox ash -n`. A shell that is not installed is skipped with a
  note.
* **A mismatch** fails with a unified diff of the first hunks of each file
  that differs. Missing and stale snapshot files also fail.
* **The update rule.** The test never rewrites the snapshot by itself.
  A change that is meant to change the output runs `make golden-update`
  (`SW_GOLDEN_UPDATE=1`), then reviews every hunk of `git diff tests/golden`
  and says in the commit message why the output changed. Any other change
  must pass `make golden` unchanged. A deliberate difference from the
  program shorewallng is derived from also gets an entry in
  `docs/DIFFERENCES.md`.
* `SW_CASES=a,b` limits the cases (the check for snapshot directories of
  removed cases is skipped then).

The snapshot depends on the host only through `/etc/services` and
`/etc/protocols` (port and protocol names) and the shells installed.

`tests/largetest.rs` (the private configuration in `largetest/`) has no
committed snapshot: its reference, written by shorewallng
(`SW_LARGETEST_UPDATE=1`), stays private in `largetest/reference/`.
`SW_DUMP_LARGETEST=DIR make test` writes its preview,
script and diagnostics to `DIR` (and `DIR/helpers`); compare two such dumps
with `diff -r`. `SW_DUMP_LARGETEST_NFT=DIR2` writes the same for its
compile with BACKEND=nftables (or the error files, `error.preview` and
`error.script`) to a directory of its own, `DIR2`, so that the iptables
dump holds the iptables outputs only.

The nftables snapshot, `tests/golden-nft/<case>/` and
`tests/golden-nft/extra/<name>/`, follows the same rules: `make
golden-update` rewrites it with the iptables snapshot, and every change in
it is reviewed. A case that the nftables writer writes completely (the
samples, the filter-table cases, `extra/nft-minimal` and
`extra/nft-minimal-v6`) has a preview and a script; any other has the
writer's error for the first rule it does not support yet, or the
configuration error that the iptables back end gives too.
`tests/golden-nft/cli/reports.txt` holds the output of `show` and `dump`
with BACKEND=nftables against recorded nft output (`golden_nftables_reports`,
from the nft 1.0.9 fixture of `v4-two-interfaces`).

---

## 10. How to ...

**Add a `shorewallng.conf` option**
1. Add a line to the table in `config/optdesc.rs`: the variant, the name,
   the field and its type (`bool` for yes/no, `TriValue`, `u32` for bits,
   `String` for text, or a type of its own in `config/values.rs` with an
   `OptionValue` impl), its `Kind` (with its default where the kind has
   one) and `CLI` if the CLI reads it. Its place in the table is its place
   in `Opt::ALL`.
2. Default and validate it in `Conf::validate` (`yes_no`,
   `numeric_option`, `check_trivalue`, ... take the default from the
   table and set the field; a `conf.rs` unit test checks that every table
   default is applied). A `String` option starts as written.
3. Read it as a field: `ctx.cfg.conf.name` (in the rule builder
   `self.cx.cfg.conf.name`, or `cfg.conf.name` with a `&Config`).
4. If the CLI needs it, mark it `CLI`, read it in `cli/env.rs::get_config`
   with the same parser from `config/values.rs` as `Conf::validate`, and
   keep the result in a typed `CliConf` field.
5. Document it in `docs/man/shorewallng.conf.xml` (`tests/man_xref.rs`
   fails otherwise) and add it to the templates in `share/configfiles/`.

**Add a capability**
Add a line to the table in `config/capdesc.rs`, add its probe to
`config/probe.rs::detect` (or to `NOT_PROBED` if it is never probed on its
own), add its `show capabilities` line to `REPORT` in
`cli/show.rs` (a unit test checks that every capability has one), and add it
to the fixtures in `tests/fixtures/capabilities/` as needed.

**Add a macro or action**
Add the file under `share/Macros/` or `share/Actions/` (and a line in
`share/actions.std` for an action). If the action needs native code, write
`?BUILTIN Name` in the file and implement it in `rules/actions.rs::builtin_action`.

**Add a CLI command**
Add an entry to `COMMANDS` in `cli/mod.rs` with its `Kind`, implement it in the
matching module, add its line to `COMMAND_LIST` in `cli/args.rs` (with its
options), and document it in
`docs/man/shorewallng.xml`. If it takes options, add a row per option to
`OPTIONS` in `cli/args.rs` with `Scope::Command(&["name"])`, read them with
`args::command_options`, and list them in the command's synopsis in
shorewallng(8) (`tests/man_xref.rs` checks both directions, and
`table_matches_the_usage_text` the usage text). A new global or
compile/check option is a row in the same table, with its help text for the
usage text, documented under Global Options or in the `check` entry. Check
the command line (options, number of operands, values that need nothing but
the command line) before the root check, and report it with
`CliError::usage`; a run-time failure is `CliError::fatal` (status 1), and
so is a generated script that fails (`failure_status`). Give the command its
row in the EXIT STATUS table of shorewallng(8). Add command lines that use
it to `tests/fixtures/cli/corpus.txt`.

**Add a configuration file**
Write a `process_*`/`setup_*` method on `RuleBuilder` (`impl RuleBuilder<'_>`)
in a new or existing `rules/` module. Open the file with
`self.open_file(name, max_format, comments_allowed, nocomment,
default_format)` and loop over `self.read(ReadOpts::NORMAL_READ)`, which
returns lines only (section 6.2); a file with sections reads whole items
with `self.read_item` and handles `Item::Section`/`Item::Builtin`
explicitly (or rejects them). Split the line with `split_line`, and call
the new method from `compiler::rule_set` (its steps are listed in
`rule_files`) at the right point in the order. What the script needs from the file goes
into the builder's state, and so into the `RuleSet`; the script stage
reads it there.

**Add a test case**
`docs/TESTING.md` ("Adding a case") gives the short form; the details:
add a golden-only case under `tests/golden/extra/<name>/` (`case.toml`
and `config/`, its main configuration file ending with
`BACKEND=iptables`), run `make golden-update` and review the new files
(section 9.1); or write a unit test that asserts on the preview text (see
the tests in `src/compiler.rs` and `compiler::tests_support`). A
configuration that many tests use goes in `tests/cases/<v4|v6>-<name>/`
instead. A change to the shared runtime (`share/runtime/`) shows in every
case's script: rewrite the snapshots and review
the change once.

---

## 11. Conventions and gotchas

* **Omitted columns are `None`.** Every file is read into a typed line
  struct once (`PolicyLine`, `ZoneLine`, `InterfaceLine`, `HostLine`,
  `TunnelLine`, `MaclistLine`, `NatLine`, `NetmapLine`, `AcctLine`,
  `ConntrackLine`, `ProviderLine`, `SnatCols`, `MangleCols`, the tc
  files' `tc_split`, and `rules::Cols` for the rules and blrules files and
  the bodies of actions, macros and inline actions), with `Option<String>`
  for each column: `None` for an omitted column or `-`, `Some("")` for
  `column=""`, which keeps its own meaning (usually an error).
  `Split::take` and `Cols::take` do the conversion; `config::columns::given`
  is for a `-` left after splitting a value (`zone:-`). The `do_*`
  matchers of `domatch.rs` and `proto.rs` take `Option<&str>`, and so do
  the column arguments of `NatArgs`, `HelperRule`, `NonatRule` and
  `ConntrackCols`; `ExpandArgs` takes `Option<String>` for SOURCE, DEST
  and ORIGINAL DEST (an empty value is none there too). A macro or inline
  action body is merged with the invocation by `rules::merge_column` (the
  invocation's value when it is given and not empty) and
  `rules::merge_macro_source_dest` (SOURCE and DEST). Where a message
  shows an omitted column as written (`Invalid DISPOSITION (-)`,
  `Unknown provider (-)`, the server of a DNAT rule without a DEST), the
  code says so in a comment. `-` inside a value (`TOS(-)`,
  `IPMARK(src,-,-)`, `persistent=-`, a CEIL of `lsceil:-`, a `-` element
  of a list or of a SOURCE list in parentheses, `zone:-`, the
  `$FW::-` that a REDIRECT rule without DEST and DEST PORT(S) builds) is
  part of the value and is checked as text. Action parameters keep their
  own syntax (`-` is empty, `--` a literal `-`). Closed sets are enums:
  `Section`, `HostType` (`ip`/`ipsec` hosts), the zone options per
  direction (`ZoneOptionSet`). `Provider::mark` and `Provider::load` are
  numbers, formatted on output (`mark_text`, `load_text`); an action's
  `proto=` option is a protocol number (`ActionDef::proto`).
* **Many columns go in a struct.** A function that takes a rule's columns
  takes them as a struct of the column values
  (`rules::rule::{HelperRule, NonatRule}`, `rules::raw::ConntrackCols`,
  `AcctRule` in `rules/accounting.rs`, `PolicyCols` in `rules/policy.rs`,
  `HostNet` in `rules/matrix.rs`, `TcFilterCols` and `TcPriCols` in
  `tc/parse.rs`), not as a long argument list. The same goes for other
  long argument lists: `chains::logging::{LogRule, LogJump}` (a LOG rule
  and a logging chain; `LogRule::new` gives the usual appended rule with
  the default limit), `rules::actions::Invocation` (what a rule passes to
  a macro or inline action), `NewGroup` in `zones.rs` and `TunnelGateway`
  in `rules/tunnels.rs`. Clippy's limit of 7 parameters holds everywhere,
  without `too_many_arguments` allows.
* **Long functions are steps over a work struct.** The work on one rule or
  entry is split into steps that share a struct (`RuleWork` in `rules/rule.rs`,
  `Expansion` in `chains/expand.rs`, `SnatRule` and `SnatIface` in
  `rules/snat.rs`, `M` in `rules/mangle.rs`, `DblChains` in
  `rules/common.rs`, `TcClassEntry` in `tc/parse.rs`, `IfaceEntry` in
  `zones.rs`, `ProvEntry` in `providers/parse.rs`, `ProvFns` in
  `providers/emit.rs`). The steps run in a fixed order, which is the order
  of the errors and warnings; keep it when you change a step. Functions
  stay under about 200 lines.
* **Options are typed after validation.** A yes/no option is a `bool`;
  `conf.text(Opt::X)` gives its text (`"Yes"` or `""`) only where
  text is needed. Before validation (`RawConf`, which the CLI reads), use
  `config::values::yes_no`, never a list of spellings.
* **Kinds are enums.** Something that has exactly one value of several (a
  zone's type, the rules section, the accounting section, a mark type) is
  an `enum`; a test for one of several values is `matches!` or a method
  such as
  `ZoneType::is_firewall_or_vserver`. A match option's class
  (`chains::OptType`) is one too.
* **Flag sets are `bitflags!` types.** Each real flag set is its own type,
  so sets cannot be mixed up (a `Restriction` is not a `TargetType`):
  `chains::{OptFlags, Restriction, MangleChains}`,
  `rules::targets::TargetType`, `rules::ActionOpts`, `EventCmd` (private
  to `rules/actions.rs`),
  `config::conf::DblFlags`, `config::values::Optimize`,
  `config::reader::ReadOpts`, `zones::IfaceIgnore`, `rtvars::GlobalVars`.
  Test with `contains` (every bit) or `intersects` (any bit). "None" is
  `empty()`. Where a flag value is
  stored in a numeric option map (an interface's `ignore` and `dbl`) or
  printed, convert with `bits()` / `from_bits_retain`; `Interface::ignore()`
  and `Interface::dbl()` do this. No `u32` flag constants.
* **Addresses are typed after validation.** `IpCtx::validate_net`,
  `validate_host`, `validate_range` and `validate_address` return
  `ipaddrs::{Host, Network, Range, Address}`: the parsed `std::net` value
  and the text as written, which is what the script echoes (`Display`
  gives the text as written, so `2001:DB8::1` keeps its case). Compare and
  compute with the values (`Ipv4Net::mask`, `u32::from(Ipv4Addr)`, the
  `IpAddr` order), never by re-reading the text. Parsing follows
  `std::net` (no IPv4 octet with a leading zero); a form that looks like
  an address but that `std::net` refuses is `AddrError::Strict` with a
  reason and is never looked up as a host name. Every address `std::net`
  accepts is valid, including IPv6 forms such as `::2:3:4:5:6:7:8` and
  `64:ff9b::192.0.2.1`; IPv6 ranges are ordered by
  value, and `normalize_6addr` (the tc u32 text) and the basic filters'
  u32 values read an embedded IPv4 part as two groups. The private module
  `ipaddrs::loose` keeps looser hand-written checks only to tell the
  rejected forms apart (the ones they accept get a reason). The IPsec `tunnel-src` and
  `tunnel-dst` values go through `ipaddrs::parse_tunnel_net`
  (`domatch::OptionValue::Network`, shared by the zones file and the IPSEC
  columns).
* **The order of the steps is significant.** Several steps of the RuleSet
  stage (section 5.2) depend on side effects of earlier ones (for example, the providers file records run-time
  variables and interface variable names before the rules do, and the
  matrix needs every rules chain to exist).
* **Errors need a location, once.** Use `ctx.err(kind, msg)` (`self.err`
  in the rule builder), or return a helper's error as it is: the stage
  adds the current position (section 6.9). Do not add `.locate(...)`
  calls; give an explicit location only when the error belongs to another
  line.
* **No item is skipped without a message.** A new file reader reads lines
  with `read_line`/`read` (section 6.2), which refuse `?BUILTIN`; do not
  write `let Item::Line(l) = item else { continue }`. A reader that takes
  whole items matches every kind.
* **Text and typed matches.** Builders return typed matches; only text
  from the configuration (after `;;`, in `IPTABLES(...)`, and the
  unchecked columns of the nat file and of `openvpn`/`generic` tunnels) is
  parsed. Collect a rule's matches in a `MatchSeq` and merge them with
  `merge_matches`, so `add_match` applies its merge rules; use
  `parse_matches` only for configuration text.
* **One port syntax.** The rules files and `stoppedrules` share
  `RuleBuilder::parse_proto_ports` (`src/proto.rs`); only the matches differ
  (`ProtoSpec::to_rule_matches`, `ProtoSpec::to_matches`). Add a protocol or port
  form there, never in one renderer. Every single port, including the
  DNAT/REDIRECT server port and the tcfilters ports, goes through
  `RuleBuilder::validate_port`.
* **Ports and ICMP types are typed after validation.** `validate_port`,
  `validate_portpair` and `validate_port_list` return
  `proto::{PortSpec, PortList}`: a `Port(u16)`, a `PortRange`, a run-time
  variable (`${var}`, kept as text), or `Empty` (a column holding
  only `!`). A service name becomes a `Port` once, in the validator.
  `ipaddrs::validate_icmp`/`validate_icmp6` return an `IcmpType` (type and
  code as numbers, plus the text as written, which keeps leading zeros).
  `Display` on each gives the script text; compute with the numbers
  (tcfilters builds its u32 matches from `(Port, mask)` pairs). The SNAT and
  MASQUERADE ports and a DNAT server port range are only checked: the script
  gets them as written.
* **Regular expressions are compiled once.** A fixed pattern is written
  `static_re!(r"...")` (defined in `lib.rs`), which compiles it on first use
  and gives a `&'static Regex`; never `Regex::new` on a fixed pattern in
  code that runs more than once. Where the pattern depends on a value from
  a fixed table, the table holds `static_re!` values (as
  `zones.rs::zone_option_format` does). Only patterns built from run-time
  input are compiled where they are used: an `=~` in a `?IF` expression
  (`config/expr.rs`), and the CLI's patterns built from its arguments
  (`cli/log.rs`, `cli/show.rs`, `cli/report.rs::user_regex`), once per
  command; `cli/report.rs::valid_regex` compiles those that are valid by
  construction (escaped text, and `cli/log.rs`'s fixed patterns, built
  once per command).
* **`unwrap` and `expect` only on invariants.** Outside tests, a value that
  can be missing because of the input becomes an `Error` (with a location);
  `unwrap`/`expect` is kept only where the code itself guarantees the
  value, with a `// invariant: ...` comment saying why it cannot fail. Prefer
  `if let`/`let ... else` over a test followed by `unwrap`. A lookup that
  repeats an earlier successful one goes through one helper with the
  comment (`TcState::device_mut`, `ProvState::provider_mut`). A panic
  that does happen is reported by the panic hook (status 70), which
  removes the lock file and the probe's scratch objects.
* **Determinism.** Output must not depend on hash order. Use
  `IndexMap`/`BTreeMap`, and keep the order of the configuration files.
* **`--test` output** has no timestamps or version numbers. The SHA-1
  placeholders are filled in only without `--test`.
* **The runtime libraries are embedded** and not installed. To change them,
  change `share/runtime/` and rebuild.
* **The JSON reader is shorewallng's own.** The CLI reads nft's JSON
  output (`nft -j`) with `backend::nftables::json`, a small hand-written
  parser (about 300 lines), because the build is offline and the binary
  small and `serde_json` is not among the vendored crates. A standard,
  widely used library such as `serde_json` would be the safer choice: it
  is tested far more widely against malformed and hostile input. If the
  dependency policy allows it, replace `json::parse` with it; the rest of
  the code reads only the `Json` values (`listing.rs`). Until then, keep
  the parser strict (RFC 8259, a nesting limit, errors instead of panics)
  and its tests (`json.rs`, and the nft fixtures in
  `tests/fixtures/nft-json/`: captured from nft 1.0.9 by `make test-nft`,
  and hand-made for nft 1.1.6 from libnftables-json(5), marked so in their
  `metainfo`).
* **Configuration text in the script.** Never `format!` a configuration
  value into a shell command as it is; use `script/quote.rs` (section 6.7),
  unless the value has been validated against a strict grammar.
* **Notices stay.** A derived file starts with its notices: in Rust, the
  `// SPDX-License-Identifier: GPL-2.0-or-later` line, the `// Derived
  from ...` line that names the original program, its version and its
  copyright holders, and `// Modified for shorewallng since 2026.` (in
  `src/tc/`, with
  `// Traffic shaping based on tc4shorewall 0.5, (c) 2005 Arne Bernin.`
  between the last two); copy them exactly from `src/ipaddrs.rs` (or
  `tests/notices.txt`). A new file of our own has only the SPDX line. In
  `share/`, a changed file carries the derivation line with
  `Modified for shorewallng since 2026.` at its end (copy it from
  `share/Macros/macro.SSH`) in place of an empty comment line of its header, beside its own
  copyright and licence lines: messages and the nftables origin comments
  give line numbers, so a header change never adds or removes a line
  (the headers of `lib.runtime` and `prog.footer` are copied into every
  compiled script, so a change there changes the output). Code moved to
  another file takes its notices with it. Every notice is listed in
  `tests/notices.txt` (section 9); `AUTHORS` names every holder and
  credit, and `pkg/deb/copyright` the licences per file.
* **Comments describe the code as it is.** A module's `//!` comment says
  what the module does now, not how it came to be; update it with the
  code. Comments in `src/` describe this code on its own terms, without
  comparisons with the program it is derived from; migration hints for
  its users go in `src/config/migration.rs`. Comments,
  tests and documentation in the repository do not refer to documents
  outside it (porting notes, task lists, work logs): `tests/doc_refs.rs`
  fails on such a reference (section 9).
