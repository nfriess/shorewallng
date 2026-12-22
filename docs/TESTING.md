# Testing shorewallng

This guide describes the tests: what each tier checks, how to run it, and
how to add a case. [DEVELOPMENT.md](DEVELOPMENT.md) describes the code, and
its section 9 the harnesses in more detail.

Build and test through the Makefile. It uses Ubuntu 24.04's versioned
toolchain (`cargo-1.91`); `make CARGO=cargo` uses another one.

## The tiers

| Tier | Files | Run with | Needs |
|------|-------|----------|-------|
| Unit tests | `#[cfg(test)]` modules in `src/` (and `src/cli/*_tests.rs`, `src/config/environment_tests.rs`, `src/chains/optimize_level8_tests.rs`, `src/chains/matches_corpus_tests.rs`, `src/chains/targets_corpus_tests.rs`) | `make test` | nothing |
| Golden snapshot | `tests/golden.rs`, `tests/golden/`, `tests/golden-nft/` | `make test`, or `make golden` alone | `sh`; `bash` and `busybox` if installed |
| Semantic (against Perl) | `tests/semantic.rs`, `tests/cases/*/perl/` | `make test` | nothing (the references are committed) |
| CLI | `tests/cli.rs` | `make test` | `unshare -rn` for some checks (skipped with a note otherwise) |
| Man cross-reference and documentation | `tests/man_xref.rs`, `tests/doc_refs.rs` | `make test` | nothing |
| Address tools | `tests/addr_golden.rs`: `ipcalc`, `iprange` and `ipdecimal` against the original shell functions | `make test` | `../old/shorewall` (skipped otherwise) |
| Canonicalizer | `tests/canon_unit.rs`: the ruleset comparison used by the semantic tests | `make test` | nothing |
| Large test | `tests/largetest.rs` | `make test` | a private configuration in `largetest/` (skipped when absent) |
| Kernel | `tests/kernel.rs`, `tests/lock.rs` (`#[ignore]`d) | `make test-kernel` | `unshare -rnm`, iptables; some checks iptables-legacy, flock and nft |
| Side by side | `tests/cli_side.rs` (`#[ignore]`d) | `make test-cli` | `unshare -rnm`, the original Shorewall 5.2.9 source in `../old/shorewall` (read only), Perl |
| Packets | `tests/packets.rs`, `tests/support/probe.rs` (opt-in) | `make test-packets` | `unshare -rnm` with network namespaces, `nsenter`, `ip`, iptables and ip6tables; nft for the nftables runs |
| nftables acceptance | `tests/nft.rs`, the large test's load test (`#[ignore]`d) | `make test-nft` | `unshare -rn`, nft |

`make clippy` must also pass with no warnings, and `make man` renders the
man pages (any message from xmllint or xsltproc fails it).

None of the tests needs root, and none touches the host's firewall,
routing, traffic shaping or system log: everything that changes kernel
state runs inside an unprivileged user and network namespace.

**Unprivileged user namespaces.** The kernel, packet, side-by-side and
some CLI tests need `unshare -rn` to work for a normal user. Stock
Ubuntu 24.04 does not allow it: it sets
`kernel.apparmor_restrict_unprivileged_userns=1`, and `unshare -rn` fails
with "write failed /proc/self/uid_map: Operation not permitted". Those
tests then skip with a note. To run them, set the sysctl to 0 on the test
machine (or give unshare an AppArmor profile that allows user
namespaces).

### Unit tests

Single functions, next to the code. Many load a case configuration with
`compiler::tests_support::case_ctx("v4-...")` and a `FakeSystem` (the test
double of the `System` trait: processes, files, the environment, time), so
they run no external program. `config/environment_tests.rs` compiles
copies of `v4-two-interfaces` with a given environment (where variables
come from, the AUTOMAKE record, shell code).

### Golden snapshot

The exact output, byte for byte, of every case: the preview (`check -r`),
the script (`compile`) or the error message, plus the CLI's help and
version texts and a table of exit statuses (`tests/golden/cli/`). Every
generated script also passes `sh -n`, `bash -n` and `busybox ash -n`.
Warnings are not stored; `WARNINGS` in `tests/golden.rs` lists the
warnings each case must show. Every case is compiled from a copy of its
configuration with `BACKEND=iptables` added when the case sets no BACKEND
(`cases::with_backend`): the cases were written for iptables, and the
default back end is nftables. The CLI exit-status table compiles the
`extra/broken` case as committed, for the default back end.

The same outputs of every case with BACKEND=nftables (the nftables
capabilities added to its capabilities file) go to a second snapshot,
`tests/golden-nft/<case>/` and `tests/golden-nft/extra/<name>/`. A case
that uses a feature the nftables back end does not support has its error
for the first such feature, or for raw iptables text that has no nftables
form (`error.preview`, `error.script`); the others are written completely.
None of those runs may give a warning about a setting that the back end
ignores (IPTABLES, IPSET, ...) more than once, the iptables runs none at
all, and a case that the iptables back end refuses must fail with the same
error. `tests/golden-nft/cli/reports.txt` holds what `show` and
`dump` print with BACKEND=nftables, run against recorded nft output (the
nft 1.0.9 listing of `v4-two-interfaces` in `tests/fixtures/nft-json/`).

The test never rewrites the snapshots by itself. After a change that is
meant to change the output, run `make golden-update` (which rewrites both)
and review every hunk of `git diff tests/golden` and every change under
`tests/golden-nft` before committing it. Any other change must pass
`make golden` unchanged.

### Semantic tests

Each case in `tests/cases/<case>/` is compiled and compared with the
committed output of Shorewall 5.2.9's Perl compiler in `perl/`. Rulesets
are compared structurally (`tests/support/canon.rs`) and shell functions
after normalization (`tests/support/script_cmp.rs`). Where shorewallng
differs on purpose, the case's `case.toml` says so (see "Adding a case").
`make perl-ref` regenerates the references; it needs Perl and the original
source tree in `../old/shorewall`.

### CLI tests

`tests/cli.rs` runs the real binary as a user would: finding its shared
files, exit statuses, usage texts, removed and unknown options, the init
script, the system-log path of `start`. The checks that start a firewall
run in `unshare -rn`.

### Man cross-reference and documentation

`tests/man_xref.rs`: every option and command in the man pages exists in
the code and the other way round, and every command has a row in the
EXIT STATUS table of shorewallng(8). `tests/doc_refs.rs`: no source, test,
documentation, packaging or build file refers to documents that are not
in the repository, and every module in `src/` has a `//!` comment that
describes it.

### Large test

`tests/largetest.rs` compiles a private real-world configuration kept in
`largetest/` (git-ignored) and compares it with its Perl reference. It
copies the configuration into `target/`, applies the migration of
[MIGRATION.md](MIGRATION.md) to the copy (removed options dropped,
`shorewall.conf` renamed, CONFIG_PATH pointed at shorewallng's
directories) and deletes the copy afterwards; `largetest/` itself is never
changed. Without `largetest/` it passes with a note.

`SW_DUMP_LARGETEST=DIR make test` writes the preview, the script and the
warnings of each run to `DIR` (and `DIR/helpers`), so that two versions can
be compared with `diff -r`.

The copy sets BACKEND=iptables (as every test copy does, `cases::with_backend`).
Each run also compiles the configuration for the default back end,
nftables (that line blanked out); it must
succeed or stop with the nftables writer's error for what it does not
support (or for text it refuses, such as raw iptables text without an
nftables form), and it prints counts only (chains and rules, or the kind of
error). `SW_DUMP_LARGETEST_NFT=DIR2` writes those outputs (`preview` or
`error.preview`, `script` or `error.script`, and the warnings) to `DIR2`
(and `DIR2/helpers`). Give it a directory of its own, never the
`SW_DUMP_LARGETEST` directory, whose `diff -r` against an older dump must
see the iptables outputs only.

Each run also prints how many matches and targets of the preview are left
as iptables text (typed modules whose arguments do not read as their type,
modules that are not typed, header values of several words, targets whose
options do not read as their type), as counts only
(`chains::census`). Cargo shows them with
`make test CARGOFLAGS="--test largetest -- --nocapture"`.

`make test-nft` also runs the large test's `#[ignore]`d load test: the
scripts of both back ends are compiled and their `setup_netfilter` loads
them inside `unshare -rn`, with stand-in values for the run-time addresses
and networks; the nftables input also passes `nft --check`. It prints the
compile and load times and counts only (chains, rules, sets, chain names
with a table prefix or an escape, rules in the mark copy chains). The
iptables output is loaded with `iptables-legacy-restore`, as iptables-nft
cannot send a batch this large from an unprivileged namespace; without
iptables-legacy only the nftables output is loaded.

### Kernel tests

`make test-kernel` compiles, starts and stops sample firewalls (and a
providers and traffic-shaping configuration) inside `unshare -rnm`, reads
rule comments and log prefixes back with `iptables-save`, sends loopback
traffic through a loopback zone, probes the capabilities (of both back
ends, also with nft or iptables left out of PATH), and checks that
the CLI's lock and the runtime library's `mutex_on` exclude each other.
With BACKEND=nftables it follows the lifecycle through the CLI: the table
after a reload equals a fresh start whatever was changed by hand, the
dynamic blacklist rules survive, a refused load never leaves an empty
table, each family's commands delete exactly that family's tables (with
other families', `inet`, `bridge`, `netdev`, iptables-nft and `docker*`
tables present), `nft monitor` sees each load as one transaction, and a
change of back end is refused until `clear`. The dynamic commands change
the table as asked and their changes survive (`nftables_dynamic_commands`:
the dynamic chain over `save`, `reload`, `restart` and `stop`/`start`,
without the opens; the rule of `iptrace` seen by `nft monitor trace`; the
dynamic blacklist set's elements over a `reload`). `save` and `restore` give the
saved table back (the counters only with `-C`), for the two-interfaces
samples and a providers and traffic-shaping configuration; a rejected
`safe-restart` and `try` with a timeout put the saved table back, an
accepted one keeps the new configuration; a load that nft refuses names
the configuration line of the refused rule and restores RESTOREFILE when
it was saved with nftables (not an iptables script); the stopped ruleset
follows ADMINISABSENTMINDED; the run-time checks of address and port
variables take and refuse values with nft alone. The reports work with no
iptables in the CLI's PATH: `status`, `show` (an iptables table's chains,
named chains, `-l`, `-b`, a missing chain), `dump`, and `reset` of one chain
and of the whole table, whose effect is read from nft's JSON listing.
The legacy-iptables part of
that last test reads the legacy `filter` table through a wrapper, because
`/proc/net/ip_tables_names` is not readable in the namespace.
A test whose tools are not usable in the namespace skips with a note.

### Side-by-side tests

`make test-cli` stages a sandbox install of the original Shorewall 5.2.9
(shell CLI and Perl compiler) from `../old/shorewall`, runs the same
command sequences (lifecycle, `try`/`safe-*`, reporting and dynamic
commands) with both CLIs, each in its own `unshare -rnm` namespace, and
compares the exit statuses, the kernel state, the VARDIR files and the
normalized output. Known, deliberate differences are listed in the test.

### Packet tests

`make test-packets` sends real packets through a started firewall. For
each case with a `topology` in its `case.toml` (see "Adding a case"),
inside `unshare -rnm`: the new network namespace is the firewall, and each
topology line adds a namespace for the hosts behind one of its
interfaces, joined to it by a veth pair whose firewall end has the
interface's name. The case is compiled (capabilities probed inside a
namespace) and its script started. Then the test binary itself, run as
the probe helper inside the namespaces, sends from the firewall and from
every host a TCP connection, a UDP datagram and an ICMP or ICMPv6 echo
request to every address of every other namespace, on a fixed set of
ports and on every port the compiled ruleset names. Each probe gives one
line: what the sender saw (`open`, `reset`, `reply`, `icmp <type>/<code>
from <address>`, `timeout`, or `dropped` when the firewall's ruleset
stopped one of its own packets and the send failed with EPERM) and where it arrived, at which address and
port (after DNAT or REDIRECT) and from which address (after SNAT).

The expected results are not written by hand; they are what the loaded
ruleset does. The tests check that two runs of each case give the same
lines, and that deleting one ACCEPT rule from the loaded ruleset (SSH from
`loc` to the firewall in `v4-two-interfaces` and `v6-two-interfaces`)
changes them, with each back end (with nftables the rule is found in
`nft -a list chain` and deleted by its handle). Each case is also compiled
with BACKEND=nftables and run with the same probes: the lines must be the
same as the iptables back end's, which is the reference
(`backends_agree::<case>`). A case that the nftables back end does not
compile yet is reported as skipped; when nft is missing, or does not run
in `unshare -rn`, the nftables tests are skipped. Each run's lines are kept
in `target/test-packets/` for comparison. Neighbour entries are static and
the ICMP rate limits are off in every namespace (for ICMPv6 also the rate
mask, which otherwise puts its errors under the global limit), so the
results do not depend on timing. Marks are seen through what they
decide: `extra/mark-masks` and `extra/mark-masks-v6` accept a port only
when the packet's mark is exactly what their mangle rules make of it
(marks copied with masks, IPMARK), and drop a TPROXY port that no socket
takes. The hosts of the n-th topology line share the MAC address
`02:00:00:00:0n:02` (hexadecimal; the firewall's end is `...:01`), so a
maclist file can name them (`extra/maclist-ttl`, `extra/maclist-ttl-v6`).
Accounting is seen in the counters once the probes are done:
`accounting_counts::accounting-counters` checks that the same rules of
the mangle table counted packets with both back ends (the counting rules
of the accounting chains, and the rules that jump to them or leave them:
the nftables back end gives every rule a counter), and,
in the nftables run with an NFACCT rule added, that its named counters
counted. A case with a `sets` file (`extra/sets`) is not run with the
iptables back end, which would need ipset (not assumed on the test host):
`sets_match_their_elements::sets` compares its nftables run with an
iptables run of `rules.addresses`, its rules with each set replaced by its
elements, and checks after the probes that the set an ADD rule filled has
each loc host (with a counter) and that the set that ADD and DEL rules
changed is empty again. The dynamic commands are run through the CLI
on the started firewall: `dynamic_commands_are_seen::v4-two-interfaces`
(and `v6-`) runs `drop`, `reject` and `open` with each back end, checks
that the probes see each of them, alike with both back ends, and that
after a `reload` the blacklist stays and the open is gone;
`dynamic_sets_are_seen::nftables::v4-two-interfaces` (and `v6-`), with
the configuration changed to a dynamic blacklist set and a dynamic zone,
blacklists a network and adds a host to the zone, then checks the probes
after the commands, after a `reload` and after `allow` and `delete`.
Logging, rate limits and routing by provider are not covered. `make test` builds the
packet tests but runs none of them. Arguments select tests by name:
`cargo test --test packets -- --ignored v6`.

### nftables acceptance tests

`make test-nft` has nft itself check the nftables back end's output, each
step inside `unshare -rn` (an unprivileged user and network namespace, so
the host's ruleset is never touched). For every case that the nftables
back end compiles, the script's own `initialize` and `setup_netfilter`
write the commands and load them, and its `stop_firewall` loads the
stopped ruleset; both pass `nft --check`, and `nft list table` shows
every chain of the preview and every comment and log prefix exactly as the
configuration gives it; nft's JSON listing of the table, read with
shorewallng's own JSON reader, agrees with the text listing (the same
chains in the same order, sets, named counters, rules with their handles,
comments). The text and JSON listings are kept in `target/tmp/nft-json/`;
`tests/fixtures/nft-json/nft-1.0.9/` holds a few of them, copied from
there, for the reader's unit tests (`nft-1.1.6-handmade/` is written by
hand from libnftables-json(5) and says so in its `metainfo`). Every chain
name of the golden previews, mapped as
the writer maps it, is declared and jumped to in one table, and comments
and log prefixes with backslashes, quotes and UTF-8 at their length limits
load and list back as written, also in the JSON listing. The elements of the sets are carried over
a reload, a stop and a start (`extra/sets-v6`: the dynamic blacklist set, a
dynamic zone's set, and with SAVE_IPSETS=Yes the sets file's sets, with
what is left of their timeouts), and across a reboot (a new namespace)
from the `ipsets.save` that `stop` wrote; without SAVE_IPSETS a reload gives the
sets file's sets the file's elements again (`extra/sets`), and elements
that the new sets do not take give a warning and a load without them.

## Variables of the test harnesses

| Variable | Used by | Effect |
|----------|---------|--------|
| `SW_CASES=a,b` | golden, semantic | Run only these cases |
| `SW_GOLDEN_UPDATE=1` | golden (`make golden-update`) | Rewrite both snapshots instead of comparing |
| `SW_DUMP_PREVIEW=DIR`, `SW_DUMP_SCRIPT=DIR` | semantic | Write each case's preview or script to `DIR` |
| `SW_DUMP_LARGETEST=DIR` | largetest | Write the outputs to `DIR` |
| `SW_DUMP_LARGETEST_NFT=DIR` | largetest | Write the outputs of the nftables compiles (the default back end) to `DIR` (a directory of its own) |
| `CLI_SIDE_SEQ=<sequence>` | side by side | Run one command sequence |
| `CLI_SIDE_STEP_TIMEOUT`, `CLI_SIDE_CASE_TIMEOUT` | side by side | Seconds before a step (default 60) or a case (default 1800) is killed |

**A controlled environment.** shorewallng reads the process environment
(variables can be used in the configuration), so the harnesses give the
code they test a fixed one: PATH, plus the variables a golden case lists in
its `case.toml` (`environment = "NAME=value"`). No result depends on the
environment of whoever runs the tests; `env WAN_HAS_IP=1 make golden`
changes nothing. PATH starts with `target/test-bin`, whose `logger` stands
in for logger(1): it writes its arguments to the file named by
`SW_TEST_LOGGER_FILE`, if set, and never to the system log. The kernel
tests run with the caller's environment.

**Copies of the configurations.** The case configurations in
`tests/cases` are the inputs of the Perl references, and some still set
options that shorewallng has removed. Every test that compiles one uses a
copy under `target/test-configs/` with those lines blanked (so line
numbers stay the same), deleted when the test ends. The copy also gets
`BACKEND=iptables` as an extra last line when the case sets no BACKEND,
so that a test compiles for iptables unless it asks for nftables
(`set_backend`) or for the default (`use_default_backend`).

## Adding a case

* **A configuration with a Perl reference:** create
  `tests/cases/<v4|v6>-<name>/` with `case.toml` (`family`,
  `capabilities` naming a fixture in `tests/fixtures/capabilities/`,
  `expect = "preview"` or `"script"`) and `config/`. Run `make perl-ref`
  for the reference, then `make golden-update` for its snapshot, and review
  both.
* **Behaviour with no Perl reference** (a fix, a feature of shorewallng's
  own, an error message): add `tests/golden/extra/<name>/` with
  `case.toml` and `config/`, run `make golden-update` and review the new
  files under `expected/`. Add a row to `WARNINGS` in `tests/golden.rs`
  when the case is about a warning.
* **A deliberate difference from Perl:** in the case's `case.toml`,
  `accepted` skips whole chains, `accepted_rule = 'TABLE:CHAIN REFERENCE
  RULE ==> NEW RULE'` replaces one rule of the reference, and
  `accepted_command = 'REFERENCE LINE ==> NEW LINE'` one script command
  (`'REFERENCE LINE ==>'`: the command is gone; lines joined by ` <NL> `,
  the same number on both sides, replace a run of consecutive lines, for a
  line that changes only where it follows another), and
  `accepted_kept_chain = 'TABLE:CHAIN'` a chain that the optimizer keeps
  where the reference copied its rules into the chains that jump to it
  (the comparison puts its rules in place of those jumps);
  give the reason in a comment. An entry that matches nothing fails the
  case. A change to the shared runtime (`share/runtime/`) is accepted once,
  in `tests/support/script_cmp.rs`.
* **Packet tests for a case:** add one `topology = "<interface>
  <firewall address>/<prefix length> <host address>... [default]"` line
  per interface of the firewall to its `case.toml`, the interface named as
  in the case's `interfaces` file. Host addresses inside the firewall's
  subnet are on the link; any other host address is routed through the
  first host (`default` sends the firewall's default route there). Run
  `make test-packets`.
* **A command line:** add it to `tests/fixtures/cli/corpus.txt`; CLI
  behaviour that needs a running firewall belongs in `tests/cli.rs` (in a
  namespace) or in the unit tests with `FakeSystem`.
* **A unit test** asserting on the preview text: see the tests in
  `src/compiler.rs` and `compiler::tests_support`.

## Test hooks of debug builds

Three environment variables change the behaviour of a debug build (the
build of `make build` and of every test target: `make test`,
`make test-kernel`, `make test-cli`, `make test-packets` and
`make test-nft` all run `cargo test`, which builds without
optimisation and with debug assertions) so that the tests can drive
interactive and timed commands. They are read only from the environment
and have no command-line or configuration equivalent. A release build
(`make release`, `make deb`, `make openwrt`) does not read them at all
(`lifecycle::test_hook`, compiled with `cfg(debug_assertions)`), so a
stray variable on a production system changes nothing.

| Variable | Effect |
|----------|--------|
| `SHOREWALLNG_TEST_ANSWER` | Answers the confirmation of `safe-start`, `safe-restart` and `safe-reload` instead of standard input: `y` or `Y` accepts the new configuration, anything else rejects it, at once. |
| `SHOREWALLNG_TEST_CLOCK=instant` | Makes waits end at once: the timeout of `try`, the confirmation of `safe-*` when no answer is set (which then counts as not confirmed), and the pauses of `logwatch`. |
| `SHOREWALLNG_TEST_ITERATIONS=N` | Stops `logwatch` after N screens. |

Do not set them where a debug build is used for real work either. With
`SHOREWALLNG_TEST_ANSWER=y`, `safe-restart` keeps a new configuration
without asking, even one that has cut you off, which defeats its purpose;
with `SHOREWALLNG_TEST_CLOCK=instant`, `try` with a timeout goes back at
once and every `safe-*` command undoes its change.
